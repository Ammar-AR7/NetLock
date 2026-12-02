export type SupportedTheme = 'dark' | 'light' | 'custom';
export type SupportedLanguage = 'ar' | 'en';
export type PrimaryColorPalette = 'indigo' | 'emerald' | 'violet' | 'rose' | 'sky' | 'amber' | (string & {});
export type SupportedFontFamily =
  | 'Cairo'
  | 'Tajawal'
  | 'Almarai'
  | 'Inter'
  | 'Roboto'
  | 'Plus Jakarta Sans';

export interface CustomColorPalette {
  canvasBg: string;
  cardBg: string;
  cardBorder: string;
  titleColor: string;
  mutedColor: string;
  primaryAccent: string;
}

export interface ThemePreset {
  id: string;
  nameAr: string;
  nameEn: string;
  accent: string;
  dark: CustomColorPalette;
  light: CustomColorPalette;
}

export const DEFAULT_DARK_PALETTE: CustomColorPalette = {
  canvasBg: '#05101A',
  cardBg: '#0A1C2E',
  cardBorder: '#123452',
  titleColor: '#F0F9FF',
  mutedColor: '#7DD3FC',
  primaryAccent: '#0EA5E9',
};

export const DEFAULT_LIGHT_PALETTE: CustomColorPalette = {
  canvasBg: '#EDF6FC',
  cardBg: '#FBFCFE',
  cardBorder: '#CEE5F6',
  titleColor: '#0F172A',
  mutedColor: '#475569',
  primaryAccent: '#0EA5E9',
};

export const DEFAULT_SWATCHES: string[] = [
  '#0EA5E9',
  '#6366F1',
  '#10B981',
  '#8B5CF6',
  '#F43F5E',
  '#F59E0B',
  '#3B82F6',
  '#14B8A6',
  '#EF4444',
  '#EC4899',
  '#0F172A',
  '#64748B',
];

export function parseHexRgb(
  hex: string,
  fallback = { r: 14, g: 165, b: 233 }
): { r: number; g: number; b: number } {
  if (!hex || typeof hex !== 'string') return fallback;
  const clean = hex.replace('#', '').trim();
  let r = fallback.r;
  let g = fallback.g;
  let b = fallback.b;
  if (clean.length === 3) {
    r = parseInt(clean[0] + clean[0], 16);
    g = parseInt(clean[1] + clean[1], 16);
    b = parseInt(clean[2] + clean[2], 16);
  } else if (clean.length >= 6) {
    r = parseInt(clean.substring(0, 2), 16);
    g = parseInt(clean.substring(2, 4), 16);
    b = parseInt(clean.substring(4, 6), 16);
  }
  if (Number.isNaN(r) || Number.isNaN(g) || Number.isNaN(b)) return fallback;
  return { r, g, b };
}

export function getHsl(r: number, g: number, b: number): { h: number; s: number; l: number } {
  const rn = r / 255;
  const gn = g / 255;
  const bn = b / 255;
  const max = Math.max(rn, gn, bn);
  const min = Math.min(rn, gn, bn);
  let h = 0;
  let s = 0;
  const l = (max + min) / 2;
  if (max !== min) {
    const d = max - min;
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    switch (max) {
      case rn:
        h = ((gn - bn) / d + (gn < bn ? 6 : 0)) / 6;
        break;
      case gn:
        h = ((bn - rn) / d + 2) / 6;
        break;
      case bn:
        h = ((rn - gn) / d + 4) / 6;
        break;
    }
    h *= 360;
  }
  return { h, s, l };
}

export function hslToHex(h: number, s: number, l: number): string {
  const hue = ((h % 360) + 360) % 360;
  const sat = Math.max(0, Math.min(1, s));
  const lig = Math.max(0, Math.min(1, l));
  const c = (1 - Math.abs(2 * lig - 1)) * sat;
  const x = c * (1 - Math.abs(((hue / 60) % 2) - 1));
  const m = lig - c / 2;
  let r = 0;
  let g = 0;
  let b = 0;
  if (hue < 60) {
    r = c;
    g = x;
  } else if (hue < 120) {
    r = x;
    g = c;
  } else if (hue < 180) {
    g = c;
    b = x;
  } else if (hue < 240) {
    g = x;
    b = c;
  } else if (hue < 300) {
    r = x;
    b = c;
  } else {
    r = c;
    b = x;
  }
  const red = Math.round((r + m) * 255)
    .toString(16)
    .padStart(2, '0');
  const green = Math.round((g + m) * 255)
    .toString(16)
    .padStart(2, '0');
  const blue = Math.round((b + m) * 255)
    .toString(16)
    .padStart(2, '0');
  return `#${red}${green}${blue}`.toUpperCase();
}

export function calculateLuminance(hex: string): number {
  if (!hex || typeof hex !== 'string') return 0;
  const { r, g, b } = parseHexRgb(hex, { r: 0, g: 0, b: 0 });
  return (0.299 * r + 0.587 * g + 0.114 * b) / 255;
}

export function calculateRelativeLuminance(hex: string): number {
  const { r, g, b } = parseHexRgb(hex, { r: 0, g: 0, b: 0 });
  const toLinear = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

export function getContrastRatio(hex1: string, hex2: string): number {
  const l1 = calculateRelativeLuminance(hex1);
  const l2 = calculateRelativeLuminance(hex2);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

export function getAccessibleTextOnBg(bgHex: string): '#FFFFFF' | '#0F172A' {
  const contrastWhite = getContrastRatio(bgHex, '#FFFFFF');
  const contrastDark = getContrastRatio(bgHex, '#0F172A');
  return contrastWhite >= contrastDark * 0.82 ? '#FFFFFF' : '#0F172A';
}

export function ensureContrastColor(
  fgHex: string,
  bgHex: string,
  minRatio: number,
  secondaryBgHex?: string
): string {
  const passesBoth = (candidate: string) => {
    const r1 = getContrastRatio(candidate, bgHex);
    const r2 = secondaryBgHex ? getContrastRatio(candidate, secondaryBgHex) : r1;
    return r1 >= minRatio && r2 >= Math.max(2.2, minRatio - 0.6);
  };

  if (passesBoth(fgHex)) return fgHex.toUpperCase();

  const fgRgb = parseHexRgb(fgHex);
  const bgRgb = parseHexRgb(bgHex);
  const fgHsl = getHsl(fgRgb.r, fgRgb.g, fgRgb.b);
  const bgHsl = getHsl(bgRgb.r, bgRgb.g, bgRgb.b);
  const isBgDark = calculateLuminance(bgHex) < 0.5;

  const targetH = fgHsl.s > 0.06 ? fgHsl.h : bgHsl.h;
  const targetS =
    fgHsl.s > 0.06 ? Math.min(0.85, Math.max(0.18, fgHsl.s)) : Math.min(0.25, bgHsl.s * 0.5);

  if (isBgDark) {
    for (let l = Math.max(fgHsl.l, 0.52); l <= 0.97; l += 0.025) {
      const candidate = hslToHex(targetH, l > 0.88 ? Math.min(0.35, targetS * 0.45) : targetS, l);
      if (passesBoth(candidate)) return candidate;
    }
    return '#F8FAFC';
  }
  for (let l = Math.min(fgHsl.l, 0.48); l >= 0.06; l -= 0.025) {
    const candidate = hslToHex(targetH, l < 0.16 ? Math.min(0.45, targetS * 0.6) : targetS, l);
    if (passesBoth(candidate)) return candidate;
  }
  return '#0F172A';
}

export function ensureSmartPaletteContrast(
  palette: CustomColorPalette,
  changedElement?: keyof CustomColorPalette
): CustomColorPalette {
  const next: CustomColorPalette = { ...palette };
  const canvasRgb = parseHexRgb(next.canvasBg, { r: 9, g: 13, b: 22 });
  const canvasHsl = getHsl(canvasRgb.r, canvasRgb.g, canvasRgb.b);
  const canvasLum = calculateLuminance(next.canvasBg);
  const isCanvasDark = canvasLum < 0.5;

  const cardRgbInitial = parseHexRgb(next.cardBg, { r: 17, g: 24, b: 39 });
  const cardHslInitial = getHsl(cardRgbInitial.r, cardRgbInitial.g, cardRgbInitial.b);
  const cardLumInitial = calculateLuminance(next.cardBg);
  const isCardDarkInitial = cardLumInitial < 0.5;

  if (changedElement === 'canvasBg') {
    const polarityMismatch =
      isCanvasDark !== isCardDarkInitial && Math.abs(canvasLum - cardLumInitial) > 0.38;
    const tooClose =
      Math.abs(canvasLum - cardLumInitial) < 0.022 &&
      getContrastRatio(next.canvasBg, next.cardBg) < 1.07;
    if (polarityMismatch || tooClose) {
      if (isCanvasDark) {
        const targetCardL =
          canvasHsl.l < 0.08 ? canvasHsl.l + 0.045 : Math.min(0.24, canvasHsl.l + 0.05);
        next.cardBg = hslToHex(
          canvasHsl.h,
          Math.min(0.48, Math.max(0.15, canvasHsl.s)),
          targetCardL
        );
      } else {
        const targetCardL =
          canvasHsl.l > 0.96 ? canvasHsl.l - 0.04 : Math.min(0.995, canvasHsl.l + 0.035);
        next.cardBg = hslToHex(canvasHsl.h, Math.min(0.25, canvasHsl.s * 0.45), targetCardL);
      }
    }
  } else if (changedElement === 'cardBg') {
    const tooClose =
      Math.abs(canvasLum - cardLumInitial) < 0.015 &&
      getContrastRatio(next.canvasBg, next.cardBg) < 1.04;
    if (tooClose) {
      const nudgedL = isCardDarkInitial
        ? Math.min(0.35, cardHslInitial.l + 0.04)
        : cardHslInitial.l > 0.95
          ? cardHslInitial.l - 0.035
          : Math.min(0.995, cardHslInitial.l + 0.035);
      next.cardBg = hslToHex(cardHslInitial.h, cardHslInitial.s, nudgedL);
    }
  }

  const cardRgb = parseHexRgb(next.cardBg);
  const cardHsl = getHsl(cardRgb.r, cardRgb.g, cardRgb.b);
  const isSurfaceDark = calculateLuminance(next.cardBg) < 0.5;

  const borderLum = calculateLuminance(next.cardBorder);
  const borderContrastWithCard = getContrastRatio(next.cardBorder, next.cardBg);
  const isBorderInvalidPolarity =
    (!isSurfaceDark && borderLum < 0.45) || (isSurfaceDark && borderLum > 0.72);
  const isBorderInvisible = borderContrastWithCard < 1.12;

  if (
    changedElement === 'canvasBg' ||
    changedElement === 'cardBg' ||
    isBorderInvalidPolarity ||
    isBorderInvisible
  ) {
    if (isSurfaceDark) {
      const borderL = Math.min(0.34, Math.max(0.15, cardHsl.l + 0.075));
      next.cardBorder = hslToHex(
        cardHsl.h,
        Math.min(0.52, Math.max(0.2, cardHsl.s * 1.1)),
        borderL
      );
    } else {
      const borderL = Math.max(0.76, Math.min(0.9, cardHsl.l - 0.1));
      next.cardBorder = hslToHex(
        cardHsl.h,
        Math.min(0.42, Math.max(0.16, cardHsl.s * 1.15)),
        borderL
      );
    }
  }

  if (getContrastRatio(next.primaryAccent, next.cardBg) < 2.15) {
    next.primaryAccent = ensureContrastColor(next.primaryAccent, next.cardBg, 2.6, next.canvasBg);
  }

  next.titleColor = ensureContrastColor(next.titleColor, next.cardBg, 4.5, next.canvasBg);
  next.mutedColor = ensureContrastColor(next.mutedColor, next.cardBg, 3.2, next.canvasBg);

  return next;
}

export function createTintedPalette(
  accent: string
): { light: CustomColorPalette; dark: CustomColorPalette } {
  const clean = accent?.trim() || '0EA5E9';
  const normalizedAccent = (clean.startsWith('#') ? clean : `#${clean}`).toUpperCase();
  const { r, g, b } = parseHexRgb(normalizedAccent);
  const { h, s } = getHsl(r, g, b);

  const darkCanvasBg = hslToHex(h, Math.min(0.4, Math.max(0.22, s * 0.45)), 0.055);
  const darkCardBg = hslToHex(h, Math.min(0.42, Math.max(0.24, s * 0.48)), 0.095);
  const darkCardBorder = hslToHex(h, Math.min(0.5, Math.max(0.3, s * 0.55)), 0.165);
  const darkTitleColor = hslToHex(h, Math.min(0.2, s * 0.15), 0.96);
  const darkMutedColor = hslToHex(h, Math.min(0.45, Math.max(0.2, s * 0.38)), 0.72);

  const lightCanvasBg = hslToHex(h, Math.min(0.36, Math.max(0.18, s * 0.32)), 0.955);
  const lightCardBg = hslToHex(h, Math.min(0.15, s * 0.12), 0.99);
  const lightCardBorder = hslToHex(h, Math.min(0.42, Math.max(0.22, s * 0.42)), 0.87);
  const lightTitleColor = hslToHex(h, Math.min(0.35, Math.max(0.15, s * 0.3)), 0.1);
  const lightMutedColor = hslToHex(h, Math.min(0.32, Math.max(0.16, s * 0.35)), 0.34);

  const darkAccent = ensureContrastColor(normalizedAccent, darkCardBg, 2.8, darkCanvasBg);
  const lightAccent = ensureContrastColor(normalizedAccent, lightCardBg, 2.4, lightCanvasBg);

  return {
    light: ensureSmartPaletteContrast({
      canvasBg: lightCanvasBg,
      cardBg: lightCardBg,
      cardBorder: lightCardBorder,
      titleColor: lightTitleColor,
      mutedColor: lightMutedColor,
      primaryAccent: lightAccent,
    }),
    dark: ensureSmartPaletteContrast({
      canvasBg: darkCanvasBg,
      cardBg: darkCardBg,
      cardBorder: darkCardBorder,
      titleColor: darkTitleColor,
      mutedColor: darkMutedColor,
      primaryAccent: darkAccent,
    }),
  };
}

export function isDarkTheme(theme: SupportedTheme, canvasBg?: string): boolean {
  if (theme === 'dark') return true;
  if (theme === 'light') return false;
  if (theme === 'custom' && canvasBg) {
    return calculateLuminance(canvasBg) < 0.5;
  }
  return true;
}

export function getPaletteContrastReport(palette: CustomColorPalette): {
  titleRatio: number;
  mutedRatio: number;
  accentRatio: number;
  grade: 'AAA' | 'AA' | 'Auto-Calibrated';
} {
  const titleRatio = Number(getContrastRatio(palette.titleColor, palette.cardBg).toFixed(1));
  const mutedRatio = Number(getContrastRatio(palette.mutedColor, palette.cardBg).toFixed(1));
  const accentRatio = Number(getContrastRatio(palette.primaryAccent, palette.cardBg).toFixed(1));
  const grade =
    titleRatio >= 7.0 && mutedRatio >= 4.0
      ? 'AAA'
      : titleRatio >= 4.5
        ? 'AA'
        : 'Auto-Calibrated';
  return { titleRatio, mutedRatio, accentRatio, grade };
}

export const THEME_PRESETS: ThemePreset[] = [
  {
    id: 'sky',
    nameAr: 'السماء الزرقاء (الافتراضي)',
    nameEn: 'Ocean Sky (Default)',
    accent: '#0EA5E9',
    dark: {
      canvasBg: '#05101A',
      cardBg: '#0A1C2E',
      cardBorder: '#123452',
      titleColor: '#F0F9FF',
      mutedColor: '#94A3B8',
      primaryAccent: '#0EA5E9',
    },
    light: {
      canvasBg: '#EDF6FC',
      cardBg: '#FBFCFE',
      cardBorder: '#CEE5F6',
      titleColor: '#0F172A',
      mutedColor: '#475569',
      primaryAccent: '#0EA5E9',
    },
  },
  {
    id: 'indigo',
    nameAr: 'إنديجو سايبر',
    nameEn: 'Cyber Indigo',
    accent: '#6366F1',
    dark: {
      canvasBg: '#090D16',
      cardBg: '#111827',
      cardBorder: '#1F2937',
      titleColor: '#F8FAFC',
      mutedColor: '#94A3B8',
      primaryAccent: '#6366F1',
    },
    light: {
      canvasBg: '#F2F4F9',
      cardBg: '#FCFCFE',
      cardBorder: '#E2E6F0',
      titleColor: '#0F172A',
      mutedColor: '#475569',
      primaryAccent: '#6366F1',
    },
  },
  {
    id: 'emerald',
    nameAr: 'غابة الزمرد',
    nameEn: 'Emerald Forest',
    accent: '#10B981',
    dark: {
      canvasBg: '#061410',
      cardBg: '#0C201A',
      cardBorder: '#14382E',
      titleColor: '#ECFDF5',
      mutedColor: '#6EE7B7',
      primaryAccent: '#10B981',
    },
    light: {
      canvasBg: '#EEF7F3',
      cardBg: '#FCFDFC',
      cardBorder: '#D2ECE0',
      titleColor: '#0F172A',
      mutedColor: '#475569',
      primaryAccent: '#10B981',
    },
  },
  {
    id: 'violet',
    nameAr: 'البنفسج الملكي',
    nameEn: 'Royal Violet',
    accent: '#8B5CF6',
    dark: {
      canvasBg: '#0E0918',
      cardBg: '#171026',
      cardBorder: '#2B1C47',
      titleColor: '#F5F3FF',
      mutedColor: '#C4B5FD',
      primaryAccent: '#8B5CF6',
    },
    light: {
      canvasBg: '#F5F1FC',
      cardBg: '#FDFBFE',
      cardBorder: '#E7DCF8',
      titleColor: '#0F172A',
      mutedColor: '#475569',
      primaryAccent: '#8B5CF6',
    },
  },
  {
    id: 'rose',
    nameAr: 'الوردي المخملي',
    nameEn: 'Velvet Rose',
    accent: '#F43F5E',
    dark: {
      canvasBg: '#14060A',
      cardBg: '#210C14',
      cardBorder: '#3C1524',
      titleColor: '#FFF1F2',
      mutedColor: '#FDA4AF',
      primaryAccent: '#F43F5E',
    },
    light: {
      canvasBg: '#FCF0F3',
      cardBg: '#FCFAFB',
      cardBorder: '#F9D6DF',
      titleColor: '#0F172A',
      mutedColor: '#475569',
      primaryAccent: '#F43F5E',
    },
  },
  {
    id: 'amber',
    nameAr: 'العنبر الدافئ',
    nameEn: 'Warm Amber',
    accent: '#F59E0B',
    dark: {
      canvasBg: '#120E08',
      cardBg: '#1C160E',
      cardBorder: '#332616',
      titleColor: '#FFFBEB',
      mutedColor: '#FCD34D',
      primaryAccent: '#F59E0B',
    },
    light: {
      canvasBg: '#FAF5EA',
      cardBg: '#FCFCFA',
      cardBorder: '#F2E5C8',
      titleColor: '#0F172A',
      mutedColor: '#475569',
      primaryAccent: '#D97706',
    },
  },
];

export function resolvePresetOrTinted(
  primaryColor: string,
  accentHex: string,
  dark: boolean
): CustomColorPalette {
  const match =
    THEME_PRESETS.find((p) => p.id === primaryColor) ||
    THEME_PRESETS.find((p) => p.accent.toLowerCase() === accentHex.toLowerCase());
  if (match) {
    return dark ? { ...match.dark } : { ...match.light };
  }
  const tinted = createTintedPalette(accentHex || '#0EA5E9');
  return dark ? tinted.dark : tinted.light;
}
