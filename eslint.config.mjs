import js from "@eslint/js"
import tseslint from "typescript-eslint"
import nextPlugin from "eslint-config-next"

export default tseslint.config(
  { ignores: [".next/**", "node_modules/**", "coverage/**", "agent-service/.venv/**", "mcp-server/.venv/**"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  ...nextPlugin,
  {
    rules: {
      "@typescript-eslint/no-unused-vars": ["warn", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
    },
  },
)
