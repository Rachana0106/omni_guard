import { useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router";
import Login from "./pages/Login";
import ForgotPassword from "./pages/ForgotPassword";
import AuthTransition from "./pages/AuthTransition";
import Dashboard from "./pages/Dashboard";
import Profile from "./pages/Profile";
import AdminPanel from "./pages/AdminPanel";
import AdminGuard from "./components/AdminGuard";
import Settings from "./pages/Settings";
import Feedback from "./pages/Feedback";
import ThreatCenter from "./pages/ThreatCenter";
import WebProtection from "./pages/WebProtection";
import FileProtection from "./pages/FileProtection";
import VoiceProtection from "./pages/VoiceProtection";
import EndpointMonitor from "./pages/EndpointMonitor";
import Reports from "./pages/Reports";
import History from "./pages/History";
import OmniCopilot from "./pages/OmniCopilot";
import { CopilotProvider } from "./context/CopilotContext";
import OmniCopilotDrawer from "./components/OmniCopilotDrawer";

function ProtectedRoute({ children }) {
  const [expired, setExpired] = useState(false);
  const loggedIn = localStorage.getItem("omniLoggedIn") === "true";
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

  return children;
}

function App() {
  return (
    <CopilotProvider>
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
      <Route path="/feedback" element={<Feedback />} />

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
    <OmniCopilotDrawer />
  </CopilotProvider>
  );
}

export default App;
