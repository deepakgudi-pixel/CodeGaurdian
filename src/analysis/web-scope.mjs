// Web sources, JS package metadata and web project configuration.
export const scriptFile = file => /\.(?:[cm]?[jt]s|[jt]sx)$/i.test(file);
export const webFile = file => scriptFile(file) ||
  /\.(?:html?|css|jsonc?|ya?ml)$/i.test(file) ||
  /(?:^|\/)(?:\.env(?:\.[\w.-]+)?|\.npmrc|yarn\.lock|pnpm-lock\.yaml)$/i.test(file);
