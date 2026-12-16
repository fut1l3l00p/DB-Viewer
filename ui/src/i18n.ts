import zhCN from '../locales/zh-CN.json';

const dictionary = zhCN as Record<string, string>;

/**
 * Translate a locale key from `ui/locales/zh-CN.json`.
 * Supports `{name}` placeholder interpolation.
 */
export function t(key: string, vars?: Record<string, string | number>): string {
  const template = dictionary[key] ?? key;
  if (!vars) {
    return template;
  }
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    Object.prototype.hasOwnProperty.call(vars, name) ? String(vars[name]) : match,
  );
}
