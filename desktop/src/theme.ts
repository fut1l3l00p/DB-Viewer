export type DensityMode = 'compact' | 'standard' | 'comfortable';

export interface ThemeTokens {
  accent: string;
  panelOpacity: number;
  radiusPanel: number;
  radiusControl: number;
  fontSize: number;
  density: DensityMode;
  /** Optional custom wallpaper: `'auto-local'` (probes `./local-bg.jpg`), data URL, or `''` for none. */
  backgroundImage?: string;
  /** Background image blur in px (0..16). */
  backgroundBlur?: number;
  /** Soft sky-blue veil opacity over background image (0..0.6). */
  backgroundTintOpacity?: number;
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

export const SKY_GLASS_THEME: ThemeDefinition = {
  schemaVersion: 1,
  id: 'sky-glass',
  name: '晴空冰透浅蓝 (Sky Glass)',
  tokens: {
    accent: '#0ea5e9',
    panelOpacity: 0.22,
    radiusPanel: 14,
    radiusControl: 9,
    fontSize: 13,
    density: 'standard',
    backgroundImage: 'auto-local',
    backgroundBlur: 1,
    backgroundTintOpacity: 0.12,
  },
};

export const GLACIAL_LIGHT_THEME: ThemeDefinition = {
  schemaVersion: 1,
  id: 'glacial-light',
  name: '冰川青雾 (Glacial Cyan)',
  tokens: {
    accent: '#06a6bd',
    panelOpacity: 0.64,
    radiusPanel: 14,
    radiusControl: 9,
    fontSize: 13,
    density: 'standard',
    backgroundImage: '',
    backgroundBlur: 0,
    backgroundTintOpacity: 0,
  },
};

export const THEME_PRESETS: ThemeDefinition[] = [SKY_GLASS_THEME, GLACIAL_LIGHT_THEME];

export const DEFAULT_THEME: ThemeDefinition = SKY_GLASS_THEME;

export const DEFAULT_LAYOUT: LayoutPreferences = {
  sidebarWidth: 224,
  inspectorWidth: 300,
  sidebarCollapsed: false,
  inspectorCollapsed: false,
};

export const ACCENT_SWATCHES = [
  '#0ea5e9', // Sky Blue (default)
  '#38bdf8', // Bright Clear Sky
  '#0284c7', // Ocean Blue
  '#06a6bd', // Aqua Cyan
  '#6366f1', // Soft Indigo
];

const THEME_STORAGE_KEY = 'fdbv.theme.v2';
const LAYOUT_STORAGE_KEY = 'fdbv.layout.v1';

let localBgAvailable: boolean | null = null;

function resolveLocalBackgroundUrl(): string {
  if (typeof window !== 'undefined' && window.location?.href) {
    try {
      return new URL('./local-bg.jpg', window.location.href).href;
    } catch {
      // Fallback to relative path in non-standard environments.
    }
  }
  return './local-bg.jpg';
}

function probeLocalBackground(onResolved: (exists: boolean) => void): void {
  if (localBgAvailable !== null) {
    onResolved(localBgAvailable);
    return;
  }
  if (typeof Image === 'undefined') {
    localBgAvailable = false;
    onResolved(false);
    return;
  }
  const img = new Image();
  img.onload = () => {
    localBgAvailable = true;
    onResolved(true);
  };
  img.onerror = () => {
    localBgAvailable = false;
    onResolved(false);
  };
  img.src = resolveLocalBackgroundUrl();
}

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

function setBackgroundCss(url: string | null): void {
  const root = document.documentElement;
  if (url) {
    root.style.setProperty('--bg-image', `url("${url.replace(/"/g, '\\"')}")`);
    root.dataset.hasBg = 'true';
  } else {
    root.style.setProperty('--bg-image', 'none');
    delete root.dataset.hasBg;
  }
}

export function applyTheme(theme: ThemeDefinition): void {
  const root = document.documentElement;
  const {
    accent,
    panelOpacity,
    radiusPanel,
    radiusControl,
    fontSize,
    density,
    backgroundImage = '',
    backgroundBlur = 1,
    backgroundTintOpacity = 0.12,
  } = theme.tokens;

  root.dataset.theme = theme.id;
  root.dataset.density = density;

  const clampedOpacity = Math.min(0.96, Math.max(0.08, panelOpacity));
  const clampedBlur = Math.min(20, Math.max(0, backgroundBlur));
  const clampedTint = Math.min(0.65, Math.max(0, backgroundTintOpacity));
  // Keep frosted glass light when highly transparent so the wallpaper stays vivid.
  const panelBlurPx = clampedOpacity < 0.35 ? 6 : clampedOpacity < 0.55 ? 10 : 16;

  root.style.setProperty('--accent', accent);
  const rgb = hexToRgbTuple(accent);
  if (rgb) {
    root.style.setProperty('--accent-rgb', rgb);
  }
  root.style.setProperty('--panel-opacity', String(clampedOpacity));
  root.style.setProperty('--glass-blur', `${panelBlurPx}px`);
  root.style.setProperty('--bg-blur', `${clampedBlur}px`);
  root.style.setProperty('--bg-tint-opacity', String(clampedTint));
  root.style.setProperty('--radius-panel', `${Math.min(20, Math.max(6, radiusPanel))}px`);
  root.style.setProperty('--radius-control', `${Math.min(14, Math.max(4, radiusControl))}px`);
  root.style.setProperty('--font-size', `${Math.min(16, Math.max(11, fontSize))}px`);

  const rowPy = density === 'compact' ? '4px' : density === 'comfortable' ? '10px' : '7px';
  root.style.setProperty('--row-py', rowPy);

  if (backgroundImage === 'auto-local') {
    probeLocalBackground((exists) => {
      if (root.dataset.theme === theme.id) {
        // Resolve against document URL (dist/index.html) instead of stylesheet URL (dist/assets/*.css).
        setBackgroundCss(exists ? resolveLocalBackgroundUrl() : null);
      }
    });
  } else if (backgroundImage.trim().length > 0) {
    setBackgroundCss(backgroundImage.trim());
  } else {
    setBackgroundCss(null);
  }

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
      backgroundImage:
        typeof parsed.tokens.backgroundImage === 'string'
          ? parsed.tokens.backgroundImage
          : DEFAULT_THEME.tokens.backgroundImage,
      backgroundBlur:
        typeof parsed.tokens.backgroundBlur === 'number'
          ? parsed.tokens.backgroundBlur
          : DEFAULT_THEME.tokens.backgroundBlur,
      backgroundTintOpacity:
        typeof parsed.tokens.backgroundTintOpacity === 'number'
          ? parsed.tokens.backgroundTintOpacity
          : DEFAULT_THEME.tokens.backgroundTintOpacity,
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
