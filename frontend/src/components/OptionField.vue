<script setup lang="ts">
import { computed } from 'vue'
import type { OptionDescriptor } from '../types'

const props = withDefaults(
  defineProps<{
    spec: OptionDescriptor
    modelValue: string
    label?: string
    readonly?: boolean
    dirty?: boolean
    showTags?: boolean
  }>(),
  {
    label: '',
    readonly: false,
    dirty: false,
    showTags: false
  }
)

const emit = defineEmits<{
  'update:modelValue': [value: string]
}>()

const isBoolean = computed(() => props.spec.validator === 'boolean')
const isEnum = computed(
  () => props.spec.validator === 'enumeration' && props.spec.allowedValues.length > 0
)
const isInteger = computed(() => props.spec.validator === 'integer')
const isFloat = computed(() => props.spec.validator === 'float_number')

const boolChecked = computed(() => props.modelValue === 'true')

const canResetDefault = computed(
  () =>
    !props.readonly &&
    !props.spec.writeOnly &&
    !props.spec.cumulative &&
    props.spec.defaultValue !== '' &&
    props.modelValue !== props.spec.defaultValue
)

const inputPlaceholder = computed(() => {
  if (props.spec.writeOnly) return '仅写入，不回显当前值'
  if (props.spec.cumulative) return '输入一条新值以追加，留空不提交'
  if (props.spec.valueHint) return props.spec.valueHint
  if (props.spec.defaultValue) return `默认：${props.spec.defaultValue}`
  return ''
})

const rangeHint = computed(() => {
  const parts: string[] = []
  if (isInteger.value || props.spec.validator === 'unit_number') {
    if (props.spec.minInt >= 0) parts.push(`最小 ${props.spec.minInt}`)
    if (props.spec.maxInt >= 0) parts.push(`最大 ${props.spec.maxInt}`)
  } else if (isFloat.value) {
    if (props.spec.minFloat >= 0) parts.push(`最小 ${props.spec.minFloat}`)
    if (props.spec.maxFloat >= 0) parts.push(`最大 ${props.spec.maxFloat}`)
  }
  return parts.join('，')
})

function onToggle(evt: Event): void {
  const checked = (evt.target as HTMLInputElement).checked
  emit('update:modelValue', checked ? 'true' : 'false')
}

function onInput(evt: Event): void {
  emit('update:modelValue', (evt.target as HTMLInputElement | HTMLSelectElement).value)
}
</script>

<template>
  <div class="opt-field" :class="{ 'is-dirty': dirty, 'is-readonly': readonly }">
    <div class="opt-head">
      <div class="opt-label-row">
        <span class="opt-title">
          <template v-if="label">{{ label }} </template>
          <code class="opt-name">{{ spec.name }}</code>
          <code v-if="spec.shortName" class="opt-short">-{{ spec.shortName }}</code>
        </span>
        <span v-if="dirty" class="opt-pill opt-pill-dirty">已修改</span>
        <span v-if="readonly" class="opt-pill opt-pill-ro">只读</span>
        <span v-if="spec.writeOnly" class="opt-pill opt-pill-wo">仅写入</span>
        <span v-if="spec.cumulative" class="opt-pill opt-pill-cum">追加</span>
      </div>
      <button
        v-if="canResetDefault"
        class="opt-reset"
        type="button"
        @click="emit('update:modelValue', spec.defaultValue)"
      >
        默认
      </button>
    </div>

    <div class="opt-control">
      <label v-if="isBoolean" class="switch">
        <input
          type="checkbox"
          :checked="boolChecked"
          :disabled="readonly"
          @change="onToggle"
        />
        <span class="switch-slider" />
        <span class="switch-text">{{ boolChecked ? '开启' : '关闭' }}</span>
      </label>

      <select
        v-else-if="isEnum"
        :value="modelValue"
        :disabled="readonly"
        @change="onInput"
      >
        <option
          v-if="modelValue !== '' && !spec.allowedValues.includes(modelValue)"
          :value="modelValue"
        >
          {{ modelValue }}
        </option>
        <option v-if="modelValue === '' && spec.defaultValue === ''" value="">（未设置）</option>
        <option v-for="val in spec.allowedValues" :key="val" :value="val">
          {{ val }}
        </option>
      </select>

      <input
        v-else-if="spec.sensitive"
        type="password"
        autocomplete="new-password"
        :value="modelValue"
        :disabled="readonly"
        :placeholder="inputPlaceholder"
        @input="onInput"
      />

      <input
        v-else-if="isInteger"
        type="number"
        step="1"
        :min="spec.minInt >= 0 ? spec.minInt : undefined"
        :max="spec.maxInt >= 0 ? spec.maxInt : undefined"
        :value="modelValue"
        :disabled="readonly"
        :placeholder="inputPlaceholder"
        @input="onInput"
      />

      <input
        v-else-if="isFloat"
        type="number"
        step="any"
        :min="spec.minFloat >= 0 ? spec.minFloat : undefined"
        :max="spec.maxFloat >= 0 ? spec.maxFloat : undefined"
        :value="modelValue"
        :disabled="readonly"
        :placeholder="inputPlaceholder"
        @input="onInput"
      />

      <input
        v-else
        type="text"
        :value="modelValue"
        :disabled="readonly"
        :placeholder="inputPlaceholder"
        @input="onInput"
      />
    </div>

    <div class="opt-desc">
      <span>{{ spec.description }}</span>
      <span v-if="spec.defaultValue !== '' && !spec.writeOnly" class="opt-meta">
        默认: {{ spec.defaultValue }}
      </span>
      <span v-if="rangeHint" class="opt-meta">{{ rangeHint }}</span>
      <span v-if="spec.cumulative" class="opt-meta">提交将按行追加，不会覆盖已有值</span>
      <span v-if="showTags && spec.tags.length > 0" class="opt-tags">
        <span v-for="t in spec.tags" :key="t" class="tag">{{ t }}</span>
      </span>
    </div>
  </div>
</template>
