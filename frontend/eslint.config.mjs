import js from '@eslint/js';
import stylistic from '@stylistic/eslint-plugin';
import eslintConfigPrettier from 'eslint-config-prettier';
import globals from 'globals';

export default [
  js.configs.recommended,
  {
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
      globals: {
        ...globals.browser,
        ...globals.node,
      },
    },
    plugins: {
      '@stylistic': stylistic,
    },
    rules: {
      '@stylistic/padding-line-between-statements': [
        'error',
        { blankLine: 'never', prev: '*', next: '*' },
        { blankLine: 'always', prev: 'import', next: '*' },
        { blankLine: 'never', prev: 'import', next: 'import' },
        {
          blankLine: 'always',
          prev: '*',
          next: ['function', 'class', 'export'],
        },
        {
          blankLine: 'always',
          prev: ['function', 'class', 'export'],
          next: '*',
        },
        // Allow blank lines before/after comments so ESLint doesn't stall on unfixable lines
        { blankLine: 'any', prev: '*', next: ['cjs-import', 'directive'] },
      ],
      '@stylistic/no-multiple-empty-lines': ['error', { max: 1, maxEOF: 0 }],
    },
  },
  // Override for CommonJS test files (.cjs)
  {
    files: ['**/*.cjs'],
    languageOptions: {
      sourceType: 'commonjs',
    },
  },
  eslintConfigPrettier,
  {
    files: ['tests/**/*.cjs', 'tests/**/*.js'],
    languageOptions: {
      sourceType: 'commonjs',
    },
    rules: {
      '@stylistic/padding-line-between-statements': 'off',
      'no-setter-return': 'off', // Allows testing broken/malicious setters in sinks.test.cjs
    },
  },
];
