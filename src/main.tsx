import React from 'react';
import ReactDOM from 'react-dom/client';
import { RouterProvider } from '@tanstack/react-router';
import './index.css';
import { AlertPopupApp } from './pages/AlertPopupApp';
import { SplashScreenApp } from './pages/SplashScreenApp';
import { router } from './router';

const view =
  typeof window !== 'undefined'
    ? new URLSearchParams(window.location.search).get('view')
    : null;

const rootEl = document.getElementById('root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      {view === 'splash' ? (
        <SplashScreenApp />
      ) : view === 'alert' ? (
        <AlertPopupApp />
      ) : (
        <RouterProvider router={router} />
      )}
    </React.StrictMode>
  );
}
