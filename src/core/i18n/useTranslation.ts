import { translations, type TranslationDict } from './translations';
import { useUIStore } from '../store/useUIStore';

export function useTranslation(): {
  t: TranslationDict;
  language: 'ar' | 'en';
  isRtl: boolean;
} {
  const language = useUIStore((s) => s.language);
  return {
    t: translations[language] as TranslationDict,
    language,
    isRtl: language === 'ar',
  };
}
