export type DensityMode = 'compact' | 'standard' | 'comfortable';

export interface ThemeTokens {
  accent: string;
  panelOpacity: number;
  radiusPanel: number;
  radiusControl: number;
  fontSize: number;
  density: DensityMode;
}

/**
 * Extensible theme definition schema reserved for future theme packs/plugins.
 * Any external theme plugin can supply this JSON structure and apply it via `applyTheme`.
 */
export interface ThemeDefinition {
  schemaVersion: 1;
  id: string;
  name: string;
  tokens: ThemeTokens;
  /** Optional raw CSS variable overrides (e.g. "--canvas-bg": "...") for full theme plugins. */
  cssVars?: Record<string, string>;
}

export interface LayoutPreferences {
  sidebarWidth: number;
  inspectorWidth: number;
  sidebarCollapsed: boolean;
  inspectorCollapsed: boolean;
}

export const DEFAULT_THEME: ThemeDefinition = {
  schemaVersion: 1,
  id: 'glacial-light',
  name: 'Glacial Cyan Mist',
  tokens: {
    accent: '#06a6bd',
    panelOpacity: 0.64,
    radiusPanel: 14,
    radiusControl: 9,
    fontSize: 13,
    density: 'standard',
  },
};

export const DEFAULT_LAYOUT: LayoutPreferences = {
  sidebarWidth: 224,
  inspectorWidth: 300,
  sidebarCollapsed: false,
  inspectorCollapsed: false,
};

export const ACCENT_SWATCHES = [
  '#06a6bd', // Fresh Aqua Cyan (default)
  '#0891b2', // Glacial Cyan
  '#0d9488', // Mint Teal
  '#0284c7', // Clear Sky Blue
  '#0e7490', // Deep Cyan
];

const THEME_STORAGE_KEY = 'fdbv.theme.v1';
const LAYOUT_STORAGE_KEY = 'fdbv.layout.v1';

function hexToRgbTuple(hex: string): string | null {
  const clean = hex.trim().replace(/^#/, '');
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) {
    return null;
  }
  const r = Number.parseInt(clean.slice(0, 2), 16);
  const g = Number.parseInt(clean.slice(2, 4), 16);
  const b = Number.parseInt(clean.slice(4, 6), 16);
  return `${r}, ${g}, ${b}`;
}

export function applyTheme(theme: ThemeDefinition): void {
  const root = document.documentElement;
  const { accent, panelOpacity, radiusPanel, radiusControl, fontSize, density } = theme.tokens;

  root.dataset.theme = theme.id;
  root.dataset.density = density;

  root.style.setProperty('--accent', accent);
  const rgb = hexToRgbTuple(accent);
  if (rgb) {
    root.style.setProperty('--accent-rgb', rgb);
  }
  root.style.setProperty('--panel-opacity', String(Math.min(0.96, Math.max(0.4, panelOpacity))));
  root.style.setProperty('--radius-panel', `${Math.min(20, Math.max(6, radiusPanel))}px`);
  root.style.setProperty('--radius-control', `${Math.min(14, Math.max(4, radiusControl))}px`);
  root.style.setProperty('--font-size', `${Math.min(16, Math.max(11, fontSize))}px`);

  const rowPy = density === 'compact' ? '4px' : density === 'comfortable' ? '10px' : '7px';
  root.style.setProperty('--row-py', rowPy);

  if (theme.cssVars) {
    for (const [key, value] of Object.entries(theme.cssVars)) {
      if (key.startsWith('--')) {
        root.style.setProperty(key, value);
      }
    }
  }
}

export function loadStoredTheme(): ThemeDefinition {
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (!raw) {
      return DEFAULT_THEME;
    }
    const parsed = JSON.parse(raw) as Partial<ThemeDefinition>;
    if (parsed.schemaVersion !== 1 || !parsed.tokens) {
      return DEFAULT_THEME;
    }
    return {
      schemaVersion: 1,
      id: typeof parsed.id === 'string' ? parsed.id : DEFAULT_THEME.id,
      name: typeof parsed.name === 'string' ? parsed.name : DEFAULT_THEME.name,
      tokens: {
        ...DEFAULT_THEME.tokens,
        ...parsed.tokens,
      },
      cssVars: parsed.cssVars,
    };
  } catch {
    return DEFAULT_THEME;
  }
}

export function saveStoredTheme(theme: ThemeDefinition): void {
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, JSON.stringify(theme));
  } catch {
    // Ignore storage quota errors in restricted webviews.
  }
}

export function parseThemeJson(raw: string): ThemeDefinition {
  const parsed = JSON.parse(raw) as Partial<ThemeDefinition>;
  if (parsed.schemaVersion !== 1 || !parsed.tokens || typeof parsed.tokens !== 'object') {
    throw new Error('Invalid ThemeDefinition schemaVersion or tokens');
  }
  return {
    schemaVersion: 1,
    id: typeof parsed.id === 'string' && parsed.id.trim() ? parsed.id : 'custom-theme',
    name: typeof parsed.name === 'string' && parsed.name.trim() ? parsed.name : 'Custom Theme',
    tokens: {
      accent:
        typeof parsed.tokens.accent === 'string'
          ? parsed.tokens.accent
          : DEFAULT_THEME.tokens.accent,
      panelOpacity:
        typeof parsed.tokens.panelOpacity === 'number'
          ? parsed.tokens.panelOpacity
          : DEFAULT_THEME.tokens.panelOpacity,
      radiusPanel:
        typeof parsed.tokens.radiusPanel === 'number'
          ? parsed.tokens.radiusPanel
          : DEFAULT_THEME.tokens.radiusPanel,
      radiusControl:
        typeof parsed.tokens.radiusControl === 'number'
          ? parsed.tokens.radiusControl
          : DEFAULT_THEME.tokens.radiusControl,
      fontSize:
        typeof parsed.tokens.fontSize === 'number'
          ? parsed.tokens.fontSize
          : DEFAULT_THEME.tokens.fontSize,
      density:
        parsed.tokens.density === 'compact' ||
        parsed.tokens.density === 'standard' ||
        parsed.tokens.density === 'comfortable'
          ? parsed.tokens.density
          : DEFAULT_THEME.tokens.density,
    },
    cssVars: parsed.cssVars,
  };
}

export function loadLayoutPrefs(): LayoutPreferences {
  try {
    const raw = window.localStorage.getItem(LAYOUT_STORAGE_KEY);
    if (!raw) {
      return DEFAULT_LAYOUT;
    }
    const parsed = JSON.parse(raw) as Partial<LayoutPreferences>;
    return {
      sidebarWidth:
        typeof parsed.sidebarWidth === 'number'
          ? Math.min(380, Math.max(170, parsed.sidebarWidth))
          : DEFAULT_LAYOUT.sidebarWidth,
      inspectorWidth:
        typeof parsed.inspectorWidth === 'number'
          ? Math.min(440, Math.max(220, parsed.inspectorWidth))
          : DEFAULT_LAYOUT.inspectorWidth,
      sidebarCollapsed: Boolean(parsed.sidebarCollapsed),
      inspectorCollapsed: Boolean(parsed.inspectorCollapsed),
    };
  } catch {
    return DEFAULT_LAYOUT;
  }
}

export function saveLayoutPrefs(prefs: LayoutPreferences): void {
  try {
    window.localStorage.setItem(LAYOUT_STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // Ignore storage errors.
  }
}
