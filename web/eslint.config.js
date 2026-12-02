// eslint.config.js — Vue 3 + TS (<script setup>) flat config. skipFormatting MUST stay
// last so ESLint yields all stylistic rules to Prettier (the two tools never fight).
import js from '@eslint/js'
import pluginVue from 'eslint-plugin-vue'
import { defineConfigWithVueTs, vueTsConfigs } from '@vue/eslint-config-typescript'
import skipFormatting from '@vue/eslint-config-prettier/skip-formatting'

export default defineConfigWithVueTs(
  { ignores: ['dist/**', 'coverage/**', 'node_modules/**', '*.config.*'] },
  js.configs.recommended,
  pluginVue.configs['flat/recommended'],
  vueTsConfigs.recommended,
  skipFormatting,
  {
    rules: {
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
      ],
      // We use type-based `defineProps<{...}>()` throughout: an optional prop
      // (`sub?: string`) already declares `undefined` as its intended default and
      // templates guard with `v-if`. require-default-prop is an Options-API
      // runtime-props rule; here it would only push semantically-wrong empty
      // defaults, so turn it off for the whole (uniformly type-based) codebase.
      'vue/require-default-prop': 'off',
    },
  },
  {
    // Base UI primitives whose single-word names are intentional. The rule guards
    // against collisions with current/future HTML elements; neither name is (or is
    // plausibly ever) a real element, so exempt just these two rather than losing
    // the protection everywhere. Any new single-word component must justify itself
    // here — keep the list explicit.
    files: ['src/components/Pagination.vue', 'src/components/Placeholder.vue'],
    rules: {
      'vue/multi-word-component-names': 'off',
    },
  },
)
