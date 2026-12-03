import { create } from 'zustand';

export interface TourStoreState {
  isOpen: boolean;
  currentIndex: number;
  startTour: (startIndex?: number) => void;
  closeTour: () => void;
  goToStep: (index: number) => void;
  nextStep: (totalSteps: number) => void;
  prevStep: () => void;
}

export const useTourStore = create<TourStoreState>((set) => ({
  isOpen: false,
  currentIndex: 0,

  startTour: (startIndex = 0) => set({ isOpen: true, currentIndex: Math.max(0, startIndex) }),
  closeTour: () => set({ isOpen: false }),
  goToStep: (index) => set({ isOpen: true, currentIndex: Math.max(0, index) }),
  nextStep: (totalSteps) =>
    set((state) => {
      if (state.currentIndex + 1 >= totalSteps) {
        return { isOpen: false, currentIndex: 0 };
      }
      return { currentIndex: state.currentIndex + 1 };
    }),
  prevStep: () =>
    set((state) => ({
      currentIndex: Math.max(0, state.currentIndex - 1),
    })),
}));
