export interface TaskFile {
  index: string
  path: string
  length: string
  completedLength: string
  selected: string
  uris?: UriEntry[]
}

export interface UriEntry {
  uri: string
  status: string
}

export interface TaskStatus {
  gid: string
  status: 'active' | 'waiting' | 'paused' | 'error' | 'complete' | 'removed'
  totalLength: string
  completedLength: string
  uploadLength?: string
  downloadSpeed: string
  uploadSpeed?: string
  connections?: string
  numSeeders?: string
  scrapeSeeders?: string
  scrapeLeechers?: string
  scrapeDownloaded?: string
  dir: string
  errorCode?: string
  errorMessage?: string
  btBackend?: string
  infoHash?: string
  files?: TaskFile[]
  bittorrent?: {
    announceList?: string[][]
    info?: {
      name?: string
    }
  }
}

export interface GlobalStat {
  downloadSpeed: string
  uploadSpeed: string
  numActive: string
  numWaiting: string
  numStopped: string
  numStoppedTotal?: string
}

export interface VersionInfo {
  version: string
  product?: string
  enabledFeatures: string[]
}

export interface SeedPressureStatus {
  enabled: boolean
  sampled: boolean
  level: 'normal' | 'soft' | 'critical'
  reason: string
  timeWaitCount: string
  nonpagedUsedBytes: string
  nonpagedLimitBytes: string
  availPhysBytes: string
  totalPhysBytes: string
}

export interface UpnpMapping {
  protocol: string
  internalPort: string
  externalPort: string
  leaseRemaining: string
  method: string
  state: string
  error: string
}

export interface UpnpStatus {
  enabled: boolean
  mappings: UpnpMapping[]
}
