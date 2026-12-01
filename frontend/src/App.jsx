import { lazy, Suspense, useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router";
import Login from "./pages/Login";
import ForgotPassword from "./pages/ForgotPassword";
import AuthTransition from "./pages/AuthTransition";
import { CopilotProvider } from "./context/CopilotContext";
import { RealtimeProvider } from "./context/RealtimeContext";
import OmniCopilotDrawer from "./components/OmniCopilotDrawer";
import AuthenticatedLayout from "./components/AuthenticatedLayout";
import ErrorBoundary from "./components/ErrorBoundary";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const Profile = lazy(() => import("./pages/Profile"));
const AdminPanel = lazy(() => import("./pages/AdminPanel"));
const AdminGuard = lazy(() => import("./components/AdminGuard"));
const Settings = lazy(() => import("./pages/Settings"));
const Feedback = lazy(() => import("./pages/Feedback"));
const ThreatCenter = lazy(() => import("./pages/ThreatCenter"));
const WebProtection = lazy(() => import("./pages/WebProtection"));
const FileProtection = lazy(() => import("./pages/FileProtection"));
const VoiceProtection = lazy(() => import("./pages/VoiceProtection"));
const EndpointMonitor = lazy(() => import("./pages/EndpointMonitor"));
const Reports = lazy(() => import("./pages/Reports"));
const IndividualScanReport = lazy(() => import("./pages/IndividualScanReport"));
const History = lazy(() => import("./pages/History"));
const OmniCopilot = lazy(() => import("./pages/OmniCopilot"));
const EmailIntelligence = lazy(() => import("./pages/EmailIntelligence"));

function ProtectedRoute({ children }) {
  const [expired, setExpired] = useState(false);
  const loggedIn = localStorage.getItem("omniLoggedIn") === "true" && Boolean(localStorage.getItem("omniToken"));
  const isDemo = localStorage.getItem("omniDemoActive") === "true";
  const demoExpiresAt = Number(localStorage.getItem("omniDemoExpiresAt"));

  useEffect(() => {
    if (!isDemo || !demoExpiresAt) return;

    const checkDemoExpiry = () => {
      if (Date.now() >= demoExpiresAt) {
        localStorage.removeItem("omniLoggedIn");
        localStorage.removeItem("omniDemoActive");
        localStorage.removeItem("omniDemoExpiresAt");
        setExpired(true);
      }
    };

    checkDemoExpiry();
    const interval = setInterval(checkDemoExpiry, 1000);
    return () => clearInterval(interval);
  }, [isDemo, demoExpiresAt]);

  if (expired || !loggedIn) {
    return <Navigate to="/" replace />;
  }

  return <AuthenticatedLayout>{children}</AuthenticatedLayout>;
}

function App() {
  return (
    <ErrorBoundary>
      <RealtimeProvider>
        <CopilotProvider>
          <Suspense fallback={<div style={{ padding: "2rem", color: "#94a3b8" }}>Loading OMNI-GUARD module...</div>}>
            <Routes>
      <Route path="/" element={<Login />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/auth-success" element={<AuthTransition />} />
      <Route
        path="/dashboard"
        element={
          <ProtectedRoute>
            <Dashboard />
          </ProtectedRoute>
        }
      />
      <Route
        path="/threats"
        element={
          <ProtectedRoute>
            <ThreatCenter />
          </ProtectedRoute>
        }
      />

      <Route
        path="/web-protection"
        element={
          <ProtectedRoute>
            <WebProtection />
          </ProtectedRoute>
        }
      />

      <Route
        path="/file-protection"
        element={
          <ProtectedRoute>
            <FileProtection />
          </ProtectedRoute>
        }
      />

      <Route
        path="/malware-analysis"
        element={<Navigate to="/file-protection" replace />}
      />

      <Route
        path="/voice-protection"
        element={
          <ProtectedRoute>
            <VoiceProtection />
          </ProtectedRoute>
        }
      />

      <Route
        path="/endpoint"
        element={
          <ProtectedRoute>
            <EndpointMonitor />
          </ProtectedRoute>
        }
      />

      <Route
        path="/reports"
        element={
          <ProtectedRoute>
            <Reports />
          </ProtectedRoute>
        }
      />

      <Route
        path="/reports/scan/:scanId"
        element={
          <ProtectedRoute>
            <IndividualScanReport />
          </ProtectedRoute>
        }
      />

      <Route
        path="/profile"
        element={
          <ProtectedRoute>
            <Profile />
          </ProtectedRoute>
        }
      />
      <Route
        path="/admin"
        element={
          <ProtectedRoute>
            <AdminGuard>
              <AdminPanel />
            </AdminGuard>
          </ProtectedRoute>
        }
      />

      <Route
        path="/history"
        element={
          <ProtectedRoute>
            <History />
          </ProtectedRoute>
        }
      />
      <Route
        path="/settings"
        element={
          <ProtectedRoute>
            <Settings />
          </ProtectedRoute>
        }
      />
      <Route
        path="/copilot"
        element={
          <ProtectedRoute>
            <OmniCopilot />
          </ProtectedRoute>
        }
      />
      <Route
        path="/email-intelligence"
        element={
          <ProtectedRoute>
            <EmailIntelligence />
          </ProtectedRoute>
        }
      />
      <Route
        path="/email-header"
        element={
          <ProtectedRoute>
            <EmailIntelligence />
          </ProtectedRoute>
        }
      />
      <Route path="/feedback" element={<Feedback />} />

      <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Suspense>
      <OmniCopilotDrawer />
        </CopilotProvider>
      </RealtimeProvider>
    </ErrorBoundary>
  );
}

export default App;
