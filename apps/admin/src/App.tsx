import React from 'react';
import { BrowserRouter } from 'react-router-dom';
import { AuthProvider } from './features/auth/AuthContext';
import { ToastProvider } from './components/ToastContext';
import { AppRouter } from './routes/AppRouter';

const routerBasename = import.meta.env.BASE_URL.replace(/\/+$/, '') || '/';

export const App: React.FC = () => (
  <BrowserRouter basename={routerBasename}>
    <ToastProvider>
      <AuthProvider>
        <AppRouter />
      </AuthProvider>
    </ToastProvider>
  </BrowserRouter>
);

export default App;
