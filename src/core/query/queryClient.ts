import { QueryClient } from '@tanstack/react-query';

let sharedQueryClient: QueryClient | null = null;

export function getAppQueryClient(): QueryClient {
  if (!sharedQueryClient) {
    sharedQueryClient = new QueryClient({
      defaultOptions: {
        queries: {
          networkMode: 'offlineFirst',
          staleTime: 1000 * 15,
          gcTime: 1000 * 60 * 60,
          retry: false,
          refetchOnWindowFocus: false,
        },
        mutations: {
          networkMode: 'offlineFirst',
        },
      },
    });
  }
  return sharedQueryClient;
}
