import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';
import { ProtectedRoute } from './components/ProtectedRoute';
import { ErrorBoundary } from './components/ErrorBoundary';
import { AppLayout } from './layouts/AppLayout';

// Auth Pages
import { LoginPage } from './pages/auth/LoginPage';
import { RegisterPage } from './pages/auth/RegisterPage';

// Enterprise Pages
import { EnterpriseDashboard } from './pages/enterprise/EnterpriseDashboard';
import { NewAccessRequestPage } from './pages/enterprise/NewAccessRequestPage';
import { RequestTrackingPage } from './pages/enterprise/RequestTrackingPage';
import { DocumentProcessingPage } from './pages/enterprise/DocumentProcessingPage';
import { ImageScannerPage } from './pages/enterprise/ImageScannerPage';

// Admin Pages
import { AdminDashboard } from './pages/admin/AdminDashboard';
import { AdminAccessRequestsPage } from './pages/admin/AdminAccessRequestsPage';
import { AdminEnterprisesPage } from './pages/admin/AdminEnterprisesPage';
import { AdminPrivacyConfigPage } from './pages/admin/AdminPrivacyConfigPage';

const RootRedirect: React.FC = () => {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50">
        <div className="w-8 h-8 border-2 border-brand-600 border-t-transparent rounded-full animate-spin" />
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return <Navigate to={user.role === 'ADMIN' ? '/admin' : '/enterprise'} replace />;
};

export const App: React.FC = () => {
  return (
    <BrowserRouter>
      <ToastProvider>
        <AuthProvider>
          <Routes>
            {/* Public Auth Routes */}
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />

            {/* Root Dispatcher */}
            <Route path="/" element={<RootRedirect />} />

            {/* Enterprise Protected Routes */}
            <Route
              path="/enterprise"
              element={
                <ProtectedRoute allowedRoles={['ENTERPRISE']}>
                  <AppLayout />
                </ProtectedRoute>
              }
            >
              <Route index element={<EnterpriseDashboard />} />
              <Route
                path="documents"
                element={
                  <ErrorBoundary fallbackTitle="Document Processing Advisory">
                    <DocumentProcessingPage />
                  </ErrorBoundary>
                }
              />
              <Route path="new-request" element={<NewAccessRequestPage />} />
              <Route path="requests" element={<RequestTrackingPage />} />
              <Route
                path="image-scanner"
                element={
                  <ErrorBoundary fallbackTitle="Image Privacy Scanner Advisory">
                    <ImageScannerPage />
                  </ErrorBoundary>
                }
              />
            </Route>

            {/* Admin Protected Routes */}
            <Route
              path="/admin"
              element={
                <ProtectedRoute allowedRoles={['ADMIN']}>
                  <AppLayout />
                </ProtectedRoute>
              }
            >
              <Route index element={<AdminDashboard />} />
              <Route path="access-requests" element={<AdminAccessRequestsPage />} />
              <Route path="enterprises" element={<AdminEnterprisesPage />} />
              <Route path="privacy-config" element={<AdminPrivacyConfigPage />} />
            </Route>

            {/* Fallback */}
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </AuthProvider>
      </ToastProvider>
    </BrowserRouter>
  );
};

export default App;
