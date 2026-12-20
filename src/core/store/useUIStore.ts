import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import {
  type CustomColorPalette,
  type PrimaryColorPalette,
  type SupportedFontFamily,
  type SupportedLanguage,
  type SupportedTheme,
  DEFAULT_DARK_PALETTE,
  DEFAULT_SWATCHES,
  THEME_PRESETS,
  createTintedPalette,
  deriveHoverAccent,
  ensureSmartPaletteContrast,
  getAccessibleTextOnBg,
  isDarkTheme,
  resolvePresetOrTinted,
} from '../theme/palette';

export interface UIState {
  theme: SupportedTheme;
  language: SupportedLanguage;
  fontSize: number;
  fontFamily: SupportedFontFamily;
  primaryColor: PrimaryColorPalette;
  customColors: CustomColorPalette;
  savedCustomPalette: CustomColorPalette;
  swatches: string[];
  sidebarCollapsed: boolean;
  autoCheckUpdates: boolean;
  autoInstallUpdates: boolean;
  shortcuts: {
    enabled: boolean;
    toggle_window: string;
    toggle_unblock_all: string;
    toggle_update_block: string;
  };

  setTheme: (theme: SupportedTheme) => void;
  toggleTheme: () => void;
  setLanguage: (lang: SupportedLanguage) => void;
  toggleLanguage: () => void;
  setFontSize: (size: number) => void;
  setFontFamily: (font: SupportedFontFamily) => void;
  applyColorPreset: (presetId: string) => void;
  setCustomAccentHex: (hex: string) => void;
  commitCustomAccentHex: (hex: string) => void;
  setElementColor: (element: keyof CustomColorPalette, color: string) => void;
  addSwatch: (hex: string) => void;
  resetColorsToDefault: () => void;
  toggleSidebarCollapsed: () => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
  setAutoCheckUpdates: (enabled: boolean) => void;
  setAutoInstallUpdates: (enabled: boolean) => void;
  setShortcutsConfig: (patch: Partial<UIState['shortcuts']>) => void;
  resetShortcutsToDefault: () => void;
}

function normalizeHex6(hex: string): string | null {
  const trimmed = hex.trim().toUpperCase();
  const clean = trimmed.startsWith('#') ? trimmed : `#${trimmed}`;
  return /^#[0-9A-F]{6}$/.test(clean) ? clean : null;
}

export const useUIStore = create<UIState>()(
  persist(
    (set) => ({
      theme: 'dark',
      language: 'ar',
      fontSize: 15,
      fontFamily: 'Cairo',
      primaryColor: 'sky',
      customColors: { ...DEFAULT_DARK_PALETTE },
      savedCustomPalette: { ...DEFAULT_DARK_PALETTE },
      swatches: [...DEFAULT_SWATCHES],
      sidebarCollapsed: false,
      autoCheckUpdates: true,
      autoInstallUpdates: false,
      shortcuts: {
        enabled: true,
        toggle_window: 'Ctrl+Alt+N',
        toggle_unblock_all: 'Ctrl+Alt+U',
        toggle_update_block: 'Ctrl+Alt+W',
      },

      setTheme: (theme) =>
        set((state) => {
          if (theme === 'custom') {
            return {
              theme: 'custom',
              customColors: ensureSmartPaletteContrast({ ...state.savedCustomPalette }, 'preserve'),
            };
          }
          const isDark = theme === 'dark';
          const palette = resolvePresetOrTinted(
            state.primaryColor,
            state.customColors.primaryAccent,
            isDark
          );
          return {
            theme,
            customColors: palette,
          };
        }),

      toggleTheme: () =>
        set((state) => {
          const currentlyDark = isDarkTheme(state.theme, state.customColors.canvasBg);
          const nextTheme: SupportedTheme = currentlyDark ? 'light' : 'dark';
          const palette = resolvePresetOrTinted(
            state.primaryColor,
            state.customColors.primaryAccent,
            nextTheme === 'dark'
          );
          return {
            theme: nextTheme,
            customColors: palette,
          };
        }),

      setLanguage: (language) => set({ language }),
      toggleLanguage: () =>
        set((state) => ({ language: state.language === 'ar' ? 'en' : 'ar' })),

      setFontSize: (fontSize) => set({ fontSize: Math.min(18, Math.max(13, fontSize)) }),
      setFontFamily: (fontFamily) => set({ fontFamily }),

      applyColorPreset: (presetId) =>
        set((state) => {
          const preset = THEME_PRESETS.find((p) => p.id === presetId) ?? THEME_PRESETS[0];
          const isDark = isDarkTheme(state.theme, state.customColors.canvasBg);
          const palette = isDark ? { ...preset.dark } : { ...preset.light };
          return {
            primaryColor: preset.id,
            theme: isDark ? 'dark' : 'light',
            customColors: palette,
          };
        }),

      setCustomAccentHex: (hex) =>
        set((state) => {
          const clean = normalizeHex6(hex);
          if (!clean) return state;
          const isDark = isDarkTheme(state.theme, state.customColors.canvasBg);
          const tinted = createTintedPalette(clean);
          const nextPalette = {
            ...(isDark ? tinted.dark : tinted.light),
            primaryAccent: clean,
          };
          return {
            primaryColor: clean,
            customColors: nextPalette,
            ...(state.theme === 'custom' ? { savedCustomPalette: nextPalette } : {}),
          };
        }),

      commitCustomAccentHex: (hex) =>
        set((state) => {
          const clean = normalizeHex6(hex);
          if (!clean) return state;
          const isDark = isDarkTheme(state.theme, state.customColors.canvasBg);
          const tinted = createTintedPalette(clean);
          const nextPalette = {
            ...(isDark ? tinted.dark : tinted.light),
            primaryAccent: clean,
          };
          const nextSwatches = state.swatches.includes(clean)
            ? state.swatches
            : [clean, ...state.swatches].slice(0, 16);
          return {
            primaryColor: clean,
            customColors: nextPalette,
            ...(state.theme === 'custom' ? { savedCustomPalette: nextPalette } : {}),
            swatches: nextSwatches,
          };
        }),

      setElementColor: (element, color) =>
        set((state) => {
          const clean = normalizeHex6(color);
          if (!clean) return state;
          const base = state.theme === 'custom' ? state.savedCustomPalette : state.customColors;
          const updated = ensureSmartPaletteContrast({ ...base, [element]: clean }, element);
          return {
            theme: 'custom',
            primaryColor: element === 'primaryAccent' ? clean : state.primaryColor,
            customColors: updated,
            savedCustomPalette: updated,
          };
        }),

      addSwatch: (hex) =>
        set((state) => {
          const clean = normalizeHex6(hex);
          if (!clean || state.swatches.includes(clean)) return state;
          return { swatches: [clean, ...state.swatches].slice(0, 16) };
        }),

      resetColorsToDefault: () =>
        set((state) => {
          const isDark = isDarkTheme(state.theme, state.customColors.canvasBg);
          const preset = THEME_PRESETS[0];
          const palette = isDark ? { ...preset.dark } : { ...preset.light };
          return {
            primaryColor: preset.id,
            theme: isDark ? 'dark' : 'light',
            customColors: palette,
            savedCustomPalette: palette,
          };
        }),

      toggleSidebarCollapsed: () =>
        set((state) => ({ sidebarCollapsed: !state.sidebarCollapsed })),
      setSidebarCollapsed: (sidebarCollapsed) => set({ sidebarCollapsed }),
      setAutoCheckUpdates: (autoCheckUpdates) => set({ autoCheckUpdates }),
      setAutoInstallUpdates: (autoInstallUpdates) => set({ autoInstallUpdates }),
      setShortcutsConfig: (patch) =>
        set((state) => ({
          shortcuts: { ...state.shortcuts, ...patch },
        })),
      resetShortcutsToDefault: () =>
        set({
          shortcuts: {
            enabled: true,
            toggle_window: 'Ctrl+Alt+N',
            toggle_unblock_all: 'Ctrl+Alt+U',
            toggle_update_block: 'Ctrl+Alt+W',
          },
        }),
    }),
    {
      name: 'netlock-ui-preferences',
      version: 1,
    }
  )
);

export function syncThemeDom(state: Pick<UIState, 'theme' | 'language' | 'fontSize' | 'fontFamily' | 'primaryColor' | 'customColors'>): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  const calibrated = ensureSmartPaletteContrast(state.customColors, 'preserve');
  const dark = isDarkTheme(state.theme, calibrated.canvasBg);

  root.classList.toggle('dark', dark);
  root.classList.toggle('light', !dark);
  root.setAttribute('lang', state.language);
  root.setAttribute('dir', state.language === 'ar' ? 'rtl' : 'ltr');
  root.setAttribute('data-accent', state.primaryColor);
  root.setAttribute('data-font-size', String(state.fontSize));
  root.style.fontSize = `${state.fontSize}px`;

  const accent = calibrated.primaryAccent || '#0EA5E9';
  const hoverAccent = deriveHoverAccent(accent, dark);
  const accentFg = getAccessibleTextOnBg(accent);
  root.style.setProperty('--primary-color', accent);
  root.style.setProperty('--primary-hover', hoverAccent);
  root.style.setProperty('--primary-soft', `${accent}24`);
  root.style.setProperty('--color-primary', accent);
  root.style.setProperty('--color-primary-foreground', accentFg);
  root.style.setProperty('--background', calibrated.canvasBg);
  root.style.setProperty('--surface-card', calibrated.cardBg);
  root.style.setProperty('--surface-border', calibrated.cardBorder);
  root.style.setProperty('--foreground', calibrated.titleColor);
  root.style.setProperty('--muted-text', calibrated.mutedColor);

  const fontStacks: Record<SupportedFontFamily, string> = {
    Cairo: "'Cairo', 'Segoe UI', Tahoma, system-ui, sans-serif",
    Tajawal: "'Tajawal', 'Segoe UI', Tahoma, system-ui, sans-serif",
    Almarai: "'Almarai', 'Segoe UI', Tahoma, system-ui, sans-serif",
    Inter: "'Inter', 'Segoe UI', system-ui, sans-serif",
    Roboto: "'Roboto', 'Segoe UI', system-ui, sans-serif",
    'Plus Jakarta Sans': "'Plus Jakarta Sans', 'Segoe UI', system-ui, sans-serif",
  };
  const stack = fontStacks[state.fontFamily] ?? fontStacks.Cairo;
  root.style.setProperty('--font-family', stack);
  root.style.fontFamily = stack;
}
