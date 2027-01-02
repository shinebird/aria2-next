#include "storage/ResumeDatabase.hpp"
#include "core/BlockingPool.hpp"
#include "segment/ByteRangeSet.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <format>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <boost/cobalt/promise.hpp>
#include <boost/scope/scope_exit.hpp>

#include <sqlite3.h>

namespace aria2_next::storage
{
    namespace
    {
        constexpr std::string_view schema_ddl = R"sql(
CREATE TABLE IF NOT EXISTS schema_meta (
    schema_version INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    gid              TEXT    NOT NULL UNIQUE,
    protocol         TEXT    NOT NULL,
    state            INTEGER NOT NULL,
    base_dir         TEXT    NOT NULL,
    primary_path     TEXT    NOT NULL,
    total_length     INTEGER NOT NULL,
    downloaded_bytes INTEGER NOT NULL,
    uploaded_bytes   INTEGER NOT NULL,
    seed_seconds     INTEGER NOT NULL,
    piece_length     INTEGER NOT NULL,
    piece_hash_alg   TEXT    NOT NULL,
    piece_bitfield   BLOB,
    whole_hash_alg   TEXT    NOT NULL,
    whole_hash       BLOB,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_primary_path ON tasks(primary_path);

CREATE TABLE IF NOT EXISTS task_files (
    task_id     INTEGER NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    file_index  INTEGER NOT NULL,
    rel_path    TEXT    NOT NULL,
    abs_path    TEXT    NOT NULL,
    offset      INTEGER NOT NULL,
    length      INTEGER NOT NULL,
    selected    INTEGER NOT NULL,
    allocated   INTEGER NOT NULL,
    mtime_ns    INTEGER NOT NULL,
    hash_alg    TEXT    NOT NULL,
    hash_digest BLOB,
    PRIMARY KEY (task_id, file_index)
);

CREATE INDEX IF NOT EXISTS idx_task_files_abs_path ON task_files(abs_path);

CREATE TABLE IF NOT EXISTS task_ranges (
    task_id          INTEGER PRIMARY KEY REFERENCES tasks(task_id) ON DELETE CASCADE,
    packed_intervals BLOB    NOT NULL
);

CREATE TABLE IF NOT EXISTS task_sources (
    task_id       INTEGER NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    ord           INTEGER NOT NULL,
    uri           TEXT    NOT NULL,
    etag          TEXT    NOT NULL,
    last_modified TEXT    NOT NULL,
    PRIMARY KEY (task_id, ord)
);

CREATE INDEX IF NOT EXISTS idx_task_sources_uri ON task_sources(uri);

CREATE TABLE IF NOT EXISTS task_options (
    task_id INTEGER NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    opt_key TEXT    NOT NULL,
    opt_val TEXT    NOT NULL,
    PRIMARY KEY (task_id, opt_key)
);

CREATE TABLE IF NOT EXISTS task_proto_ext (
    task_id      INTEGER NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    proto_ns     TEXT    NOT NULL,
    ext_version  INTEGER NOT NULL,
    payload_blob BLOB,
    payload_json TEXT    NOT NULL,
    PRIMARY KEY (task_id, proto_ns)
);

CREATE TABLE IF NOT EXISTS alt_svc_cache (
    origin_key      TEXT    PRIMARY KEY,
    h3_port         INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL
);
)sql";

        auto unixNowSeconds() noexcept -> std::int64_t
        {
            return std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                .count();
        }

        auto execSql(sqlite3* db, const char* sql) -> void
        {
            char* err_msg = nullptr;
            const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err_msg);
            if (rc != SQLITE_OK)
            {
                std::string msg = err_msg != nullptr ? std::string(err_msg) : sqlite3_errmsg(db);
                sqlite3_free(err_msg);
                throw std::runtime_error(std::format("SQLite error: {}", msg));
            }
        }

        class StmtGuard
        {
            public:
                StmtGuard(sqlite3* db, std::string_view sql)
                {
                    const int rc = sqlite3_prepare_v2(db, sql.data(), static_cast<int>(sql.size()),
                                                      &stmt_, nullptr);
                    if (rc != SQLITE_OK || stmt_ == nullptr)
                    {
                        throw std::runtime_error(
                            std::format("SQLite prepare failed: {}", sqlite3_errmsg(db)));
                    }
                }

                ~StmtGuard()
                {
                    if (stmt_ != nullptr)
                    {
                        sqlite3_finalize(stmt_);
                    }
                }

                StmtGuard(const StmtGuard&) = delete;
                auto operator=(const StmtGuard&) -> StmtGuard& = delete;

                [[nodiscard]] auto raw() const noexcept -> sqlite3_stmt* { return stmt_; }
                void execute() const
                {
                    if (sqlite3_step(stmt_) != SQLITE_DONE)
                        throw std::runtime_error(sqlite3_errmsg(sqlite3_db_handle(stmt_)));
                }

            private:
                sqlite3_stmt* stmt_ = nullptr;
        };

        class TxGuard
        {
            public:
                explicit TxGuard(sqlite3* db) : db_(db) { execSql(db_, "BEGIN IMMEDIATE;"); }

                ~TxGuard()
                {
                    if (!committed_ && db_ != nullptr)
                    {
                        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
                    }
                }

                TxGuard(const TxGuard&) = delete;
                auto operator=(const TxGuard&) -> TxGuard& = delete;

                auto commit() -> void
                {
                    execSql(db_, "COMMIT;");
                    committed_ = true;
                }

            private:
                sqlite3* db_ = nullptr;
                bool committed_ = false;
        };

        auto bindText(sqlite3_stmt* stmt, int idx, std::string_view text) -> void
        {
            sqlite3_bind_text(stmt, idx, text.data(), static_cast<int>(text.size()),
                              SQLITE_TRANSIENT);
        }

        auto bindBlob(sqlite3_stmt* stmt, int idx, std::span<const std::byte> blob) -> void
        {
            if (blob.empty())
            {
                sqlite3_bind_blob(stmt, idx, "", 0, SQLITE_STATIC);
            }
            else
            {
                sqlite3_bind_blob(stmt, idx, blob.data(), static_cast<int>(blob.size()),
                                  SQLITE_TRANSIENT);
            }
        }

        auto columnText(sqlite3_stmt* stmt, int col) -> std::string
        {
            const unsigned char* raw = sqlite3_column_text(stmt, col);
            const int len = sqlite3_column_bytes(stmt, col);
            if (raw == nullptr || len <= 0)
            {
                return {};
            }
            return {reinterpret_cast<const char*>(raw),
                    static_cast<std::size_t>(
                        len)}; // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
        }

        auto columnBlob(sqlite3_stmt* stmt, int col) -> std::vector<std::byte>
        {
            const void* raw = sqlite3_column_blob(stmt, col);
            const int len = sqlite3_column_bytes(stmt, col);
            if (raw == nullptr || len <= 0)
            {
                return {};
            }
            const auto* ptr = static_cast<const std::byte*>(raw);
            return {ptr, ptr + static_cast<std::size_t>(
                                   len)}; // NOLINT(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        }

        auto hydrateChildTables(sqlite3* db, ResumeRecord& rec) -> void
        {
            {
                const StmtGuard stmt(db,
                                     "SELECT packed_intervals FROM task_ranges WHERE task_id = ?;");
                sqlite3_bind_int64(stmt.raw(), 1, rec.task_id_);
                if (sqlite3_step(stmt.raw()) == SQLITE_ROW)
                {
                    const auto blob = columnBlob(stmt.raw(), 0);
                    if (auto parsed = segment::ByteRangeSet::deserializePackedLe(blob);
                        parsed.has_value())
                    {
                        rec.completed_ranges_ = std::move(*parsed);
                    }
                }
            }
            {
                const StmtGuard stmt(
                    db,
                    "SELECT file_index, rel_path, abs_path, offset, length, selected, allocated, "
                    "mtime_ns, hash_alg, hash_digest FROM task_files WHERE task_id = ? "
                    "ORDER BY file_index;");
                sqlite3_bind_int64(stmt.raw(), 1, rec.task_id_);
                while (sqlite3_step(stmt.raw()) == SQLITE_ROW)
                {
                    ResumeFileEntry entry;
                    entry.file_index_ =
                        static_cast<std::uint32_t>(sqlite3_column_int64(stmt.raw(), 0));
                    entry.rel_path_ = columnText(stmt.raw(), 1);
                    entry.abs_path_ = columnText(stmt.raw(), 2);
                    entry.offset_ = static_cast<std::uint64_t>(sqlite3_column_int64(stmt.raw(), 3));
                    entry.length_ = static_cast<std::uint64_t>(sqlite3_column_int64(stmt.raw(), 4));
                    entry.selected_ = sqlite3_column_int(stmt.raw(), 5) != 0;
                    entry.allocated_ = sqlite3_column_int(stmt.raw(), 6) != 0;
                    entry.mtime_ns_ = sqlite3_column_int64(stmt.raw(), 7);
                    entry.hash_alg_ = columnText(stmt.raw(), 8);
                    entry.hash_digest_ = columnBlob(stmt.raw(), 9);
                    rec.files_.push_back(std::move(entry));
                }
            }
            {
                const StmtGuard stmt(
                    db, "SELECT uri, etag, last_modified FROM task_sources WHERE task_id = ? "
                        "ORDER BY ord;");
                sqlite3_bind_int64(stmt.raw(), 1, rec.task_id_);
                while (sqlite3_step(stmt.raw()) == SQLITE_ROW)
                {
                    rec.sources_.push_back({
                        .uri_ = columnText(stmt.raw(), 0),
                        .etag_ = columnText(stmt.raw(), 1),
                        .last_modified_ = columnText(stmt.raw(), 2),
                    });
                }
            }
            {
                const StmtGuard stmt(
                    db, "SELECT opt_key, opt_val FROM task_options WHERE task_id = ?;");
                sqlite3_bind_int64(stmt.raw(), 1, rec.task_id_);
                while (sqlite3_step(stmt.raw()) == SQLITE_ROW)
                {
                    rec.options_.emplace(columnText(stmt.raw(), 0), columnText(stmt.raw(), 1));
                }
            }
            {
                const StmtGuard stmt(db, "SELECT proto_ns, ext_version, payload_blob, payload_json "
                                         "FROM task_proto_ext WHERE task_id = ?;");
                sqlite3_bind_int64(stmt.raw(), 1, rec.task_id_);
                while (sqlite3_step(stmt.raw()) == SQLITE_ROW)
                {
                    rec.proto_extensions_.push_back({
                        .proto_ns_ = columnText(stmt.raw(), 0),
                        .ext_version_ =
                            static_cast<std::uint32_t>(sqlite3_column_int64(stmt.raw(), 1)),
                        .payload_blob_ = columnBlob(stmt.raw(), 2),
                        .payload_json_ = columnText(stmt.raw(), 3),
                    });
                }
            }
        }

        auto querySingleTask(sqlite3* db, std::string_view where_clause, std::string_view key)
            -> std::optional<ResumeRecord>
        {
            const std::string sql = std::format(
                "SELECT task_id, gid, protocol, state, base_dir, primary_path, total_length, "
                "downloaded_bytes, uploaded_bytes, seed_seconds, piece_length, piece_hash_alg, "
                "piece_bitfield, whole_hash_alg, whole_hash FROM tasks WHERE {} "
                "ORDER BY updated_at DESC LIMIT 1;",
                where_clause);
            const StmtGuard stmt(db, sql);
            bindText(stmt.raw(), 1, key);
            if (sqlite3_step(stmt.raw()) != SQLITE_ROW)
            {
                return std::nullopt;
            }

            ResumeRecord rec;
            rec.task_id_ = sqlite3_column_int64(stmt.raw(), 0);
            rec.gid_ = columnText(stmt.raw(), 1);
            rec.protocol_ = columnText(stmt.raw(), 2);
            rec.state_ = static_cast<PersistedTaskState>(sqlite3_column_int(stmt.raw(), 3));
            rec.base_dir_ = columnText(stmt.raw(), 4);
            rec.primary_path_ = columnText(stmt.raw(), 5);
            rec.total_length_ = static_cast<std::uint64_t>(sqlite3_column_int64(stmt.raw(), 6));
            rec.downloaded_bytes_ = static_cast<std::uint64_t>(sqlite3_column_int64(stmt.raw(), 7));
            rec.uploaded_bytes_ = static_cast<std::uint64_t>(sqlite3_column_int64(stmt.raw(), 8));
            rec.seed_seconds_ = sqlite3_column_int64(stmt.raw(), 9);
            rec.piece_length_ = static_cast<std::uint32_t>(sqlite3_column_int64(stmt.raw(), 10));
            rec.piece_hash_alg_ = columnText(stmt.raw(), 11);
            rec.piece_bitfield_ = columnBlob(stmt.raw(), 12);
            rec.whole_hash_alg_ = columnText(stmt.raw(), 13);
            rec.whole_hash_ = columnBlob(stmt.raw(), 14);

            hydrateChildTables(db, rec);
            return rec;
        }
    } // namespace

    struct ResumeDatabase::Impl
    {
            core::BlockingPool* pool_ = nullptr;
            core::SerialQueuePtr queue_;
            sqlite3* db_ = nullptr;
            std::atomic_bool may_have_rows_{true};
            std::atomic_size_t pending_upserts_{0U};

            ~Impl()
            {
                if (db_ != nullptr)
                {
                    sqlite3_close_v2(db_);
                    db_ = nullptr;
                }
            }
    };

    ResumeDatabase::ResumeDatabase(core::BlockingPool& pool) : impl_(std::make_shared<Impl>())
    {
        impl_->pool_ = &pool;
        impl_->queue_ = pool.createSerialQueue();
    }

    ResumeDatabase::~ResumeDatabase() = default;

    auto ResumeDatabase::asyncOpen(std::string db_path) -> boost::cobalt::promise<void>
    {
        auto state = impl_;
        co_await state->pool_->asyncRunSerial(
            *state->queue_, [state, db_path = std::move(db_path)]() -> void
            {
                if (state->db_ != nullptr)
                {
                    sqlite3_close_v2(state->db_);
                    state->db_ = nullptr;
                }

                if (db_path != ":memory:")
                {
                    const std::u8string_view u8_view(
                        reinterpret_cast<const char8_t*>(db_path.data()),
                        db_path.size()); // NOLINT(cppcoreguidelines-pro-type-reinterpret-cast)
                    const std::filesystem::path fs_path(u8_view);
                    if (const auto parent = fs_path.parent_path(); !parent.empty())
                    {
                        std::error_code ec;
                        std::filesystem::create_directories(parent, ec);
                    }
                }

                const int rc = sqlite3_open_v2(
                    db_path.c_str(), &state->db_,
                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr);
                if (rc != SQLITE_OK || state->db_ == nullptr)
                {
                    const std::string err =
                        state->db_ != nullptr ? sqlite3_errmsg(state->db_) : "out of memory";
                    if (state->db_ != nullptr)
                    {
                        sqlite3_close_v2(state->db_);
                        state->db_ = nullptr;
                    }
                    throw std::runtime_error(
                        std::format("Failed to open resume DB '{}': {}", db_path, err));
                }

                execSql(state->db_, "PRAGMA journal_mode = WAL;");
                execSql(state->db_, "PRAGMA synchronous = NORMAL;");
                execSql(state->db_, "PRAGMA foreign_keys = ON;");
                execSql(state->db_, "PRAGMA busy_timeout = 5000;");
                execSql(state->db_, schema_ddl.data());
                bool has_rows = false;
                {
                    const StmtGuard probe(state->db_, "SELECT 1 FROM tasks LIMIT 1;");
                    has_rows = (sqlite3_step(probe.raw()) == SQLITE_ROW);
                }
                if (has_rows)
                {
                    state->may_have_rows_.store(true, std::memory_order_release);
                }
                else if (state->pending_upserts_.load(std::memory_order_acquire) == 0U)
                {
                    state->may_have_rows_.store(false, std::memory_order_release);
                }
            });
    }

    auto ResumeDatabase::asyncClose() -> boost::cobalt::promise<void>
    {
        auto state = impl_;
        co_await state->pool_->asyncRunSerial(*state->queue_, [state]() -> void
                                              {
                                                  if (state->db_ != nullptr)
                                                  {
                                                      sqlite3_close_v2(state->db_);
                                                      state->db_ = nullptr;
                                                  }
                                                  state->may_have_rows_.store(
                                                      true, std::memory_order_release);
                                              });
    }

    auto ResumeDatabase::asyncFindByPrimaryPath(std::string normalized_path)
        -> boost::cobalt::promise<std::optional<ResumeRecord>>
    {
        auto state = impl_;
        if (!state->may_have_rows_.load(std::memory_order_acquire))
        {
            co_return std::nullopt;
        }
        std::optional<ResumeRecord> found;
        co_await state->pool_->asyncRunSerial(
            *state->queue_, [state, path = std::move(normalized_path), &found]() -> void
            {
                if (state->db_ == nullptr)
                {
                    return;
                }
                found = querySingleTask(state->db_, "primary_path = ?", path);
            });
        co_return found;
    }

    auto ResumeDatabase::asyncFindByGid(std::string gid)
        -> boost::cobalt::promise<std::optional<ResumeRecord>>
    {
        auto state = impl_;
        if (!state->may_have_rows_.load(std::memory_order_acquire))
        {
            co_return std::nullopt;
        }
        std::optional<ResumeRecord> found;
        co_await state->pool_->asyncRunSerial(
            *state->queue_, [state, gid_val = std::move(gid), &found]() -> void
            {
                if (state->db_ == nullptr)
                {
                    return;
                }
                found = querySingleTask(state->db_, "gid = ?", gid_val);
            });
        co_return found;
    }

    auto ResumeDatabase::asyncUpsertTask(ResumeRecord record)
        -> boost::cobalt::promise<std::int64_t>
    {
        auto state = impl_;
        state->pending_upserts_.fetch_add(1U, std::memory_order_acq_rel);
        state->may_have_rows_.store(true, std::memory_order_release);
        const boost::scope::scope_exit done(
            [state]() noexcept
            { state->pending_upserts_.fetch_sub(1U, std::memory_order_acq_rel); });
        std::int64_t assigned_id = 0LL;
        co_await state->pool_->asyncRunSerial(
            *state->queue_, [state, rec = std::move(record), &assigned_id]() -> void
            {
                if (state->db_ == nullptr)
                {
                    throw std::runtime_error("ResumeDatabase is not open");
                }
                TxGuard tx(state->db_);
                if (rec.task_id_ > 0)
                {
                    StmtGuard rebind(state->db_,
                                     "UPDATE tasks SET gid=? WHERE task_id=? AND gid<>?");
                    bindText(rebind.raw(), 1, rec.gid_);
                    sqlite3_bind_int64(rebind.raw(), 2, rec.task_id_);
                    bindText(rebind.raw(), 3, rec.gid_);
                    if (sqlite3_step(rebind.raw()) != SQLITE_DONE)
                        throw std::runtime_error(sqlite3_errmsg(state->db_));
                }
                const auto now = unixNowSeconds();

                {
                    const StmtGuard stmt(
                        state->db_,
                        "INSERT INTO tasks (gid, protocol, state, base_dir, primary_path, "
                        "total_length, downloaded_bytes, uploaded_bytes, seed_seconds, "
                        "piece_length, piece_hash_alg, piece_bitfield, whole_hash_alg, whole_hash, "
                        "created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(gid) DO UPDATE SET "
                        "protocol=excluded.protocol, state=excluded.state, "
                        "base_dir=excluded.base_dir, primary_path=excluded.primary_path, "
                        "total_length=excluded.total_length, "
                        "downloaded_bytes=excluded.downloaded_bytes, "
                        "uploaded_bytes=excluded.uploaded_bytes, "
                        "seed_seconds=excluded.seed_seconds, piece_length=excluded.piece_length, "
                        "piece_hash_alg=excluded.piece_hash_alg, "
                        "piece_bitfield=excluded.piece_bitfield, "
                        "whole_hash_alg=excluded.whole_hash_alg, whole_hash=excluded.whole_hash, "
                        "updated_at=excluded.updated_at "
                        "WHERE (tasks.protocol='bt')=(excluded.protocol='bt') "
                        "AND (tasks.protocol<>'bt' OR tasks.primary_path=excluded.primary_path);");
                    bindText(stmt.raw(), 1, rec.gid_);
                    bindText(stmt.raw(), 2, rec.protocol_);
                    sqlite3_bind_int(stmt.raw(), 3, static_cast<int>(rec.state_));
                    bindText(stmt.raw(), 4, rec.base_dir_);
                    bindText(stmt.raw(), 5, rec.primary_path_);
                    sqlite3_bind_int64(stmt.raw(), 6,
                                       static_cast<sqlite3_int64>(rec.total_length_));
                    sqlite3_bind_int64(stmt.raw(), 7,
                                       static_cast<sqlite3_int64>(rec.downloaded_bytes_));
                    sqlite3_bind_int64(stmt.raw(), 8,
                                       static_cast<sqlite3_int64>(rec.uploaded_bytes_));
                    sqlite3_bind_int64(stmt.raw(), 9,
                                       static_cast<sqlite3_int64>(rec.seed_seconds_));
                    sqlite3_bind_int64(stmt.raw(), 10,
                                       static_cast<sqlite3_int64>(rec.piece_length_));
                    bindText(stmt.raw(), 11, rec.piece_hash_alg_);
                    bindBlob(stmt.raw(), 12, rec.piece_bitfield_);
                    bindText(stmt.raw(), 13, rec.whole_hash_alg_);
                    bindBlob(stmt.raw(), 14, rec.whole_hash_);
                    sqlite3_bind_int64(stmt.raw(), 15, static_cast<sqlite3_int64>(now));
                    sqlite3_bind_int64(stmt.raw(), 16, static_cast<sqlite3_int64>(now));
                    stmt.execute();
                    if (!sqlite3_changes(state->db_))
                        throw std::runtime_error("GID belongs to a different download");
                }

                {
                    const StmtGuard id_stmt(state->db_, "SELECT task_id FROM tasks WHERE gid = ?;");
                    bindText(id_stmt.raw(), 1, rec.gid_);
                    if (sqlite3_step(id_stmt.raw()) != SQLITE_ROW)
                    {
                        throw std::runtime_error("Failed to retrieve upserted task_id");
                    }
                    assigned_id = sqlite3_column_int64(id_stmt.raw(), 0);
                }

                {
                    const auto packed = rec.completed_ranges_.serializePackedLe();
                    const StmtGuard stmt(
                        state->db_,
                        "INSERT INTO task_ranges (task_id, packed_intervals) VALUES (?, ?) "
                        "ON CONFLICT(task_id) DO UPDATE SET "
                        "packed_intervals=excluded.packed_intervals;");
                    sqlite3_bind_int64(stmt.raw(), 1, assigned_id);
                    bindBlob(stmt.raw(), 2, packed);
                    stmt.execute();
                }

                {
                    const StmtGuard del(state->db_, "DELETE FROM task_files WHERE task_id = ?;");
                    sqlite3_bind_int64(del.raw(), 1, assigned_id);
                    del.execute();

                    const StmtGuard ins(
                        state->db_,
                        "INSERT INTO task_files (task_id, file_index, rel_path, abs_path, offset, "
                        "length, selected, allocated, mtime_ns, hash_alg, hash_digest) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);");
                    for (const auto& file : rec.files_)
                    {
                        sqlite3_reset(ins.raw());
                        sqlite3_clear_bindings(ins.raw());
                        sqlite3_bind_int64(ins.raw(), 1, assigned_id);
                        sqlite3_bind_int64(ins.raw(), 2,
                                           static_cast<sqlite3_int64>(file.file_index_));
                        bindText(ins.raw(), 3, file.rel_path_);
                        bindText(ins.raw(), 4, file.abs_path_);
                        sqlite3_bind_int64(ins.raw(), 5, static_cast<sqlite3_int64>(file.offset_));
                        sqlite3_bind_int64(ins.raw(), 6, static_cast<sqlite3_int64>(file.length_));
                        sqlite3_bind_int(ins.raw(), 7, file.selected_ ? 1 : 0);
                        sqlite3_bind_int(ins.raw(), 8, file.allocated_ ? 1 : 0);
                        sqlite3_bind_int64(ins.raw(), 9,
                                           static_cast<sqlite3_int64>(file.mtime_ns_));
                        bindText(ins.raw(), 10, file.hash_alg_);
                        bindBlob(ins.raw(), 11, file.hash_digest_);
                        ins.execute();
                    }
                }

                {
                    const StmtGuard del(state->db_, "DELETE FROM task_sources WHERE task_id = ?;");
                    sqlite3_bind_int64(del.raw(), 1, assigned_id);
                    del.execute();

                    const StmtGuard ins(
                        state->db_,
                        "INSERT INTO task_sources (task_id, ord, uri, etag, last_modified) "
                        "VALUES (?, ?, ?, ?, ?);");
                    int ord = 0;
                    for (const auto& src : rec.sources_)
                    {
                        sqlite3_reset(ins.raw());
                        sqlite3_clear_bindings(ins.raw());
                        sqlite3_bind_int64(ins.raw(), 1, assigned_id);
                        sqlite3_bind_int(ins.raw(), 2, ord++);
                        bindText(ins.raw(), 3, src.uri_);
                        bindText(ins.raw(), 4, src.etag_);
                        bindText(ins.raw(), 5, src.last_modified_);
                        ins.execute();
                    }
                }

                {
                    const StmtGuard del(state->db_, "DELETE FROM task_options WHERE task_id = ?;");
                    sqlite3_bind_int64(del.raw(), 1, assigned_id);
                    del.execute();

                    const StmtGuard ins(
                        state->db_,
                        "INSERT INTO task_options (task_id, opt_key, opt_val) VALUES (?, ?, ?);");
                    for (const auto& [key, val] : rec.options_)
                    {
                        sqlite3_reset(ins.raw());
                        sqlite3_clear_bindings(ins.raw());
                        sqlite3_bind_int64(ins.raw(), 1, assigned_id);
                        bindText(ins.raw(), 2, key);
                        bindText(ins.raw(), 3, val);
                        ins.execute();
                    }
                }

                {
                    const StmtGuard del(state->db_,
                                        "DELETE FROM task_proto_ext WHERE task_id = ?;");
                    sqlite3_bind_int64(del.raw(), 1, assigned_id);
                    del.execute();

                    const StmtGuard ins(
                        state->db_,
                        "INSERT INTO task_proto_ext (task_id, proto_ns, ext_version, payload_blob, "
                        "payload_json) VALUES (?, ?, ?, ?, ?);");
                    for (const auto& ext : rec.proto_extensions_)
                    {
                        sqlite3_reset(ins.raw());
                        sqlite3_clear_bindings(ins.raw());
                        sqlite3_bind_int64(ins.raw(), 1, assigned_id);
                        bindText(ins.raw(), 2, ext.proto_ns_);
                        sqlite3_bind_int64(ins.raw(), 3,
                                           static_cast<sqlite3_int64>(ext.ext_version_));
                        bindBlob(ins.raw(), 4, ext.payload_blob_);
                        bindText(ins.raw(), 5, ext.payload_json_);
                        ins.execute();
                    }
                }

                tx.commit();
            });
        co_return assigned_id;
    }

    auto ResumeDatabase::asyncUpdateProgress(std::int64_t task_id, std::uint64_t downloaded_bytes,
                                             std::uint64_t uploaded_bytes,
                                             segment::ByteRangeSet completed_ranges)
        -> boost::cobalt::promise<void>
    {
        auto state = impl_;
        co_await state->pool_->asyncRunSerial(
            *state->queue_,
            [state, task_id, downloaded_bytes, uploaded_bytes,
             ranges = std::move(completed_ranges)]() -> void
            {
                if (state->db_ == nullptr)
                {
                    return;
                }
                TxGuard tx(state->db_);
                const auto now = unixNowSeconds();
                {
                    const StmtGuard stmt(
                        state->db_,
                        "UPDATE tasks SET downloaded_bytes = ?, uploaded_bytes = ?, updated_at = ? "
                        "WHERE task_id = ?;");
                    sqlite3_bind_int64(stmt.raw(), 1, static_cast<sqlite3_int64>(downloaded_bytes));
                    sqlite3_bind_int64(stmt.raw(), 2, static_cast<sqlite3_int64>(uploaded_bytes));
                    sqlite3_bind_int64(stmt.raw(), 3, static_cast<sqlite3_int64>(now));
                    sqlite3_bind_int64(stmt.raw(), 4, task_id);
                    stmt.execute();
                }
                {
                    const auto packed = ranges.serializePackedLe();
                    const StmtGuard stmt(
                        state->db_,
                        "INSERT INTO task_ranges (task_id, packed_intervals) VALUES (?, ?) "
                        "ON CONFLICT(task_id) DO UPDATE SET "
                        "packed_intervals=excluded.packed_intervals;");
                    sqlite3_bind_int64(stmt.raw(), 1, task_id);
                    bindBlob(stmt.raw(), 2, packed);
                    stmt.execute();
                }
                tx.commit();
            });
    }

    auto ResumeDatabase::asyncMarkActive(std::int64_t task_id) -> boost::cobalt::promise<void>
    {
        auto state = impl_;
        co_await state->pool_->asyncRunSerial(
            *state->queue_, [state, task_id]
            {
                if (!state->db_)
                    throw std::runtime_error("ResumeDatabase is not open");
                const StmtGuard stmt(state->db_, "UPDATE tasks SET state=? WHERE task_id=?;");
                sqlite3_bind_int(stmt.raw(), 1, static_cast<int>(PersistedTaskState::active));
                sqlite3_bind_int64(stmt.raw(), 2, task_id);
                stmt.execute();
            });
    }
    auto ResumeDatabase::asyncReplaceSources(std::int64_t task_id, std::vector<std::string> uris)
        -> boost::cobalt::promise<void>
    {
        auto state = impl_;
        co_await state->pool_->asyncRunSerial(
            *state->queue_, [state, task_id, uris = std::move(uris)]() -> void
            {
                if (state->db_ == nullptr)
                {
                    return;
                }
                TxGuard tx(state->db_);
                std::unordered_map<std::string, std::pair<std::string, std::string>> existing;
                {
                    const StmtGuard sel(
                        state->db_,
                        "SELECT uri, etag, last_modified FROM task_sources WHERE task_id = ?;");
                    sqlite3_bind_int64(sel.raw(), 1, task_id);
                    while (sqlite3_step(sel.raw()) == SQLITE_ROW)
                    {
                        const auto* u = sqlite3_column_text(sel.raw(), 0);
                        const auto* e = sqlite3_column_text(sel.raw(), 1);
                        const auto* lm = sqlite3_column_text(sel.raw(), 2);
                        if (u != nullptr)
                        {
                            existing.emplace(
                                reinterpret_cast<const char*>(u),
                                std::pair<std::string, std::string>{
                                    e != nullptr ? reinterpret_cast<const char*>(e) : "",
                                    lm != nullptr ? reinterpret_cast<const char*>(lm) : ""});
                        }
                    }
                }
                {
                    const StmtGuard del(state->db_, "DELETE FROM task_sources WHERE task_id = ?;");
                    sqlite3_bind_int64(del.raw(), 1, task_id);
                    del.execute();
                }
                {
                    const StmtGuard ins(state->db_,
                                        "INSERT INTO task_sources (task_id, ord, uri, etag, "
                                        "last_modified) VALUES (?, ?, ?, ?, ?);");
                    for (std::size_t idx = 0U; idx < uris.size(); ++idx)
                    {
                        const auto& uri = uris[idx];
                        std::string etag;
                        std::string last_mod;
                        if (const auto it = existing.find(uri); it != existing.end())
                        {
                            etag = it->second.first;
                            last_mod = it->second.second;
                        }
                        sqlite3_reset(ins.raw());
                        sqlite3_clear_bindings(ins.raw());
                        sqlite3_bind_int64(ins.raw(), 1, task_id);
                        sqlite3_bind_int64(ins.raw(), 2, static_cast<sqlite3_int64>(idx));
                        bindText(ins.raw(), 3, uri);
                        bindText(ins.raw(), 4, etag);
                        bindText(ins.raw(), 5, last_mod);
                        ins.execute();
                    }
                }
                {
                    const StmtGuard upd(state->db_,
                                        "UPDATE tasks SET updated_at = ? WHERE task_id = ?;");
                    sqlite3_bind_int64(upd.raw(), 1, unixNowSeconds());
                    sqlite3_bind_int64(upd.raw(), 2, task_id);
                    upd.execute();
                }
                tx.commit();
            });
    }

    auto ResumeDatabase::asyncReplaceValidatedSources(const ResumeRecord& expected,
                                                      const std::vector<ResumeSourceEntry>& sources,
                                                      ProtocolExtensionBlob guard)
        -> boost::cobalt::promise<void>
    {
        auto state = impl_;
        // The caller owns the immutable snapshots through completion of the serial job.
        co_await state->pool_->asyncRunSerial(
            *state->queue_, [state, &expected, &sources, &guard]
            {
                auto* db = state->db_;
                if (!db || sources.empty())
                    throw std::runtime_error("Resume database unavailable");
                TxGuard tx(db);
                const auto current = querySingleTask(db, "gid = ?", expected.gid_);
                if (!current || current->task_id_ != expected.task_id_ ||
                    current->primary_path_ != expected.primary_path_ ||
                    current->protocol_ != expected.protocol_ ||
                    current->downloaded_bytes_ != expected.downloaded_bytes_ ||
                    current->whole_hash_alg_ != expected.whole_hash_alg_ ||
                    current->whole_hash_ != expected.whole_hash_ ||
                    !std::ranges::equal(current->proto_extensions_, expected.proto_extensions_,
                                        [](const auto& a, const auto& b)
                                        {
                                            return a.proto_ns_ == b.proto_ns_ &&
                                                   a.ext_version_ == b.ext_version_ &&
                                                   a.payload_json_ == b.payload_json_ &&
                                                   a.payload_blob_ == b.payload_blob_;
                                        }) ||
                    current->total_length_ != expected.total_length_ ||
                    current->completed_ranges_.serializePackedLe() !=
                        expected.completed_ranges_.serializePackedLe() ||
                    !std::ranges::equal(current->sources_, expected.sources_,
                                        [](const auto& a, const auto& b)
                                        {
                                            return a.uri_ == b.uri_ && a.etag_ == b.etag_ &&
                                                   a.last_modified_ == b.last_modified_;
                                        }))
                    throw std::runtime_error("Checkpoint changed during validation");

                const auto id = expected.task_id_;
                const StmtGuard del(db, "DELETE FROM task_sources WHERE task_id=?;");
                sqlite3_bind_int64(del.raw(), 1, id);
                del.execute();
                const StmtGuard ins(db,
                                    "INSERT INTO task_sources(task_id,ord,uri,etag,last_modified) "
                                    "VALUES(?,?,?,?,?);");
                std::int64_t ordinal = 0;
                for (const auto& entry : sources)
                {
                    sqlite3_reset(ins.raw());
                    sqlite3_bind_int64(ins.raw(), 1, id);
                    sqlite3_bind_int64(ins.raw(), 2, ordinal++);
                    bindText(ins.raw(), 3, entry.uri_);
                    bindText(ins.raw(), 4, entry.etag_);
                    bindText(ins.raw(), 5, entry.last_modified_);
                    ins.execute();
                }
                const StmtGuard ext(db, "INSERT OR REPLACE INTO task_proto_ext"
                                        "(task_id,proto_ns,ext_version,payload_blob,payload_json) "
                                        "VALUES(?,?,?,?,?);");
                sqlite3_bind_int64(ext.raw(), 1, id);
                bindText(ext.raw(), 2, guard.proto_ns_);
                sqlite3_bind_int64(ext.raw(), 3, guard.ext_version_);
                bindBlob(ext.raw(), 4, guard.payload_blob_);
                bindText(ext.raw(), 5, guard.payload_json_);
                ext.execute();
                const StmtGuard upd(db, "UPDATE tasks SET updated_at=? WHERE task_id=?;");
                sqlite3_bind_int64(upd.raw(), 1, unixNowSeconds());
                sqlite3_bind_int64(upd.raw(), 2, id);
                upd.execute();
                tx.commit();
            });
    }

    auto ResumeDatabase::asyncRelocateTask(
        std::int64_t task_id, std::string new_base_dir, std::string new_primary_path,
        std::vector<std::pair<std::uint32_t, std::pair<std::string, std::string>>> updated_files)
        -> boost::cobalt::promise<void>
    {
        auto state = impl_;
        co_await state->pool_->asyncRunSerial(
            *state->queue_,
            [state, task_id, base_dir = std::move(new_base_dir),
             primary_path = std::move(new_primary_path), files = std::move(updated_files)]() -> void
            {
                if (state->db_ == nullptr)
                {
                    return;
                }
                TxGuard tx(state->db_);
                {
                    const StmtGuard upd(state->db_,
                                        "UPDATE tasks SET base_dir = ?, primary_path = ?, "
                                        "updated_at = ? WHERE task_id = ?;");
                    bindText(upd.raw(), 1, base_dir);
                    bindText(upd.raw(), 2, primary_path);
                    sqlite3_bind_int64(upd.raw(), 3, unixNowSeconds());
                    sqlite3_bind_int64(upd.raw(), 4, task_id);
                    upd.execute();
                }
                {
                    const StmtGuard upd_file(state->db_,
                                             "UPDATE task_files SET rel_path = ?, abs_path = ? "
                                             "WHERE task_id = ? AND file_index = ?;");
                    for (const auto& [file_index, paths] : files)
                    {
                        sqlite3_reset(upd_file.raw());
                        sqlite3_clear_bindings(upd_file.raw());
                        bindText(upd_file.raw(), 1, paths.first);
                        bindText(upd_file.raw(), 2, paths.second);
                        sqlite3_bind_int64(upd_file.raw(), 3, task_id);
                        sqlite3_bind_int64(upd_file.raw(), 4,
                                           static_cast<sqlite3_int64>(file_index));
                        upd_file.execute();
                    }
                }
                tx.commit();
            });
    }

    auto ResumeDatabase::asyncDeleteTask(std::int64_t task_id) -> boost::cobalt::promise<void>
    {
        auto state = impl_;
        co_await state->pool_->asyncRunSerial(
            *state->queue_, [state, task_id]() -> void
            {
                if (state->db_ == nullptr)
                {
                    return;
                }
                const StmtGuard stmt(state->db_, "DELETE FROM tasks WHERE task_id = ?;");
                sqlite3_bind_int64(stmt.raw(), 1, task_id);
                stmt.execute();
            });
    }

    auto ResumeDatabase::asyncLoadAltSvcCache()
        -> boost::cobalt::promise<std::vector<AltSvcCacheEntry>>
    {
        auto state = impl_;
        std::vector<AltSvcCacheEntry> entries;
        co_await state->pool_->asyncRunSerial(
            *state->queue_, [state, &entries]() -> void
            {
                if (state->db_ == nullptr)
                {
                    return;
                }
                const std::int64_t now_unix = unixNowSeconds();
                const StmtGuard stmt(
                    state->db_, "SELECT origin_key, h3_port, expires_at_unix FROM alt_svc_cache "
                                "WHERE expires_at_unix > ?1;");
                sqlite3_bind_int64(stmt.raw(), 1, now_unix);
                while (sqlite3_step(stmt.raw()) == SQLITE_ROW)
                {
                    const std::int64_t port = sqlite3_column_int64(stmt.raw(), 1);
                    if (port <= 0 || port > 65535)
                    {
                        continue;
                    }
                    entries.push_back(AltSvcCacheEntry{
                        .origin_key_ = columnText(stmt.raw(), 0),
                        .h3_port_ = static_cast<std::uint16_t>(port),
                        .expires_at_unix_ = sqlite3_column_int64(stmt.raw(), 2),
                    });
                }
            });
        co_return entries;
    }

    auto ResumeDatabase::asyncSaveAltSvcCache(std::vector<AltSvcCacheEntry> upserts,
                                              std::vector<std::string> deletes)
        -> boost::cobalt::promise<void>
    {
        if (upserts.empty() && deletes.empty())
        {
            co_return;
        }
        auto state = impl_;
        co_await state->pool_->asyncRunSerial(
            *state->queue_,
            [state, upserts = std::move(upserts), deletes = std::move(deletes)]() -> void
            {
                if (state->db_ == nullptr)
                {
                    throw std::runtime_error("Alt-Svc database is not open");
                }
                const std::int64_t now_unix = unixNowSeconds();
                TxGuard tx(state->db_);
                if (!deletes.empty() ||
                    std::ranges::any_of(upserts, [now_unix](const auto& item)
                                        { return item.expires_at_unix_ <= now_unix; }))
                {
                    const StmtGuard del_stmt(state->db_,
                                             "DELETE FROM alt_svc_cache WHERE origin_key = ?1;");
                    auto remove = [&](const std::string& key)
                    {
                        sqlite3_reset(del_stmt.raw());
                        sqlite3_clear_bindings(del_stmt.raw());
                        bindText(del_stmt.raw(), 1, key);
                        del_stmt.execute();
                    };
                    for (const auto& key : deletes)
                        remove(key);
                    for (const auto& item : upserts)
                        if (item.expires_at_unix_ <= now_unix)
                            remove(item.origin_key_);
                }
                if (!upserts.empty())
                {
                    const StmtGuard up_stmt(
                        state->db_,
                        "INSERT INTO alt_svc_cache (origin_key, h3_port, expires_at_unix) "
                        "VALUES (?1, ?2, ?3) "
                        "ON CONFLICT(origin_key) DO UPDATE SET "
                        "h3_port = excluded.h3_port, "
                        "expires_at_unix = excluded.expires_at_unix;");
                    for (const auto& entry : upserts)
                    {
                        if (entry.origin_key_.empty() || entry.h3_port_ == 0U ||
                            entry.expires_at_unix_ <= now_unix)
                        {
                            continue;
                        }
                        sqlite3_reset(up_stmt.raw());
                        sqlite3_clear_bindings(up_stmt.raw());
                        bindText(up_stmt.raw(), 1, entry.origin_key_);
                        sqlite3_bind_int64(up_stmt.raw(), 2, entry.h3_port_);
                        sqlite3_bind_int64(up_stmt.raw(), 3, entry.expires_at_unix_);
                        up_stmt.execute();
                    }
                }
                const StmtGuard prune_stmt(
                    state->db_, "DELETE FROM alt_svc_cache WHERE expires_at_unix <= ?1;");
                sqlite3_bind_int64(prune_stmt.raw(), 1, now_unix);
                prune_stmt.execute();
                tx.commit();
            });
    }
} // namespace aria2_next::storage
