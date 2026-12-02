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

  setTheme: (theme: SupportedTheme) => void;
  toggleTheme: () => void;
  setLanguage: (lang: SupportedLanguage) => void;
  toggleLanguage: () => void;
  setFontSize: (size: number) => void;
  setFontFamily: (font: SupportedFontFamily) => void;
  applyColorPreset: (presetId: string) => void;
  setCustomAccentHex: (hex: string) => void;
  setElementColor: (element: keyof CustomColorPalette, color: string) => void;
  addSwatch: (hex: string) => void;
  resetColorsToDefault: () => void;
  toggleSidebarCollapsed: () => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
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

      setTheme: (theme) =>
        set((state) => {
          if (theme === 'custom') {
            return {
              theme: 'custom',
              customColors: ensureSmartPaletteContrast({ ...state.savedCustomPalette }),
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
          const clean = hex.trim().startsWith('#') ? hex.trim().toUpperCase() : `#${hex.trim().toUpperCase()}`;
          if (!/^#[0-9A-F]{6}$/i.test(clean)) return state;
          const isDark = isDarkTheme(state.theme, state.customColors.canvasBg);
          const tinted = createTintedPalette(clean);
          const nextPalette = isDark ? tinted.dark : tinted.light;
          return {
            primaryColor: clean,
            customColors: nextPalette,
            savedCustomPalette: nextPalette,
          };
        }),

      setElementColor: (element, color) =>
        set((state) => {
          const base = state.theme === 'custom' ? state.savedCustomPalette : state.customColors;
          const updated = ensureSmartPaletteContrast({ ...base, [element]: color }, element);
          return {
            theme: 'custom',
            customColors: updated,
            savedCustomPalette: updated,
          };
        }),

      addSwatch: (hex) =>
        set((state) => {
          const clean = hex.trim().toUpperCase();
          if (!/^#[0-9A-F]{6}$/.test(clean) || state.swatches.includes(clean)) return state;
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
  const calibrated = ensureSmartPaletteContrast(state.customColors);
  const dark = isDarkTheme(state.theme, calibrated.canvasBg);

  root.classList.toggle('dark', dark);
  root.classList.toggle('light', !dark);
  root.setAttribute('lang', state.language);
  root.setAttribute('dir', state.language === 'ar' ? 'rtl' : 'ltr');
  root.setAttribute('data-accent', state.primaryColor);
  root.setAttribute('data-font-size', String(state.fontSize));
  root.style.fontSize = `${state.fontSize}px`;

  const accent = calibrated.primaryAccent || '#0EA5E9';
  const accentFg = getAccessibleTextOnBg(accent);
  root.style.setProperty('--primary-color', accent);
  root.style.setProperty('--primary-hover', accent);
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
