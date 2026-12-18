import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { RouteTitle } from "./components/RouteTitle";
import { LoadingMark } from "./components/LoadingMark";
import { AdminDashboardPage } from "./admin/AdminDashboardPage";
import { AdminFilesPage } from "./admin/AdminFilesPage";
import { AdminNotificationsPage } from "./admin/AdminNotificationsPage";
import { AdminProfilePage } from "./admin/AdminProfilePage";
import { AdminSettingsPage } from "./admin/AdminSettingsPage";
import { AdminShell } from "./admin/AdminShell";
import { AdminUserDetailPage } from "./admin/AdminUserDetailPage";
import { AdminUsersPage } from "./admin/AdminUsersPage";
import { ForgotPage } from "./pages/ForgotPage";
import { LoginPage } from "./pages/LoginPage";
import { ResetPage } from "./pages/ResetPage";
import { SharedReportPage } from "./pages/SharedReportPage";
import { SignupPage } from "./pages/SignupPage";
import { VerifyPage } from "./pages/VerifyPage";
import { UserDashboardPage } from "./user/UserDashboardPage";
import { UserIntegrationsPage } from "./user/UserIntegrationsPage";
import { UserInvitePage } from "./user/UserInvitePage";
import { UserNotificationsPage } from "./user/UserNotificationsPage";
import { UserAutoFixPage } from "./user/UserAutoFixPage";
import { UserPentestingPage } from "./user/UserPentestingPage";
import { UserProfilePage } from "./user/UserProfilePage";
import { UserNewProjectPage } from "./user/UserNewProjectPage";
import { UserProjectDetailPage } from "./user/UserProjectDetailPage";
import { UserProjectsPage } from "./user/UserProjectsPage";
import { UserScanDetailPage } from "./user/UserScanDetailPage";
import { UserScansPage } from "./user/UserScansPage";
import { UserSettingsPage } from "./user/UserSettingsPage";
import { UserShell } from "./user/UserShell";

const AdminSecurityPage = lazy(() =>
  import("./admin/AdminSecurityPage").then((m) => ({ default: m.AdminSecurityPage }))
);

export default function App() {
  return (
    <>
      <RouteTitle />
      <Routes>
      <Route path="/" element={<LoginPage />} />
      <Route path="/signup" element={<SignupPage />} />
      <Route path="/forgot" element={<ForgotPage />} />
      <Route path="/reset" element={<ResetPage />} />
      <Route path="/verify" element={<VerifyPage />} />
      <Route path="/report/:token" element={<SharedReportPage />} />

      <Route path="/admin" element={<Navigate to="/admin/" replace />} />
      <Route element={<AdminShell />}>
        <Route path="/admin/" element={<AdminDashboardPage />} />
        <Route path="/admin/directory" element={<AdminUsersPage />} />
        <Route path="/admin/directory/:userId" element={<AdminUserDetailPage />} />
        <Route path="/admin/notifications" element={<AdminNotificationsPage />} />
        <Route path="/admin/files" element={<AdminFilesPage />} />
        <Route
          path="/admin/audit"
          element={
            <Suspense fallback={<LoadingMark label="Loading audit trail…" />}>
              <AdminSecurityPage defaultTab="audit" />
            </Suspense>
          }
        />
        <Route
          path="/admin/security"
          element={
            <Suspense fallback={<LoadingMark label="Loading security…" />}>
              <AdminSecurityPage />
            </Suspense>
          }
        />
        <Route path="/admin/profile" element={<AdminProfilePage />} />
        <Route path="/admin/settings" element={<AdminSettingsPage />} />
      </Route>

      <Route path="/user" element={<Navigate to="/user/" replace />} />
      <Route element={<UserShell />}>
        <Route path="/user/" element={<UserDashboardPage />} />
        <Route path="/user/projects" element={<UserProjectsPage />} />
        <Route path="/user/projects/new" element={<UserNewProjectPage />} />
        <Route path="/user/projects/:projectId" element={<UserProjectDetailPage />} />
        <Route path="/user/projects/:projectId/scans/:scanId" element={<UserScanDetailPage />} />
        <Route path="/user/scans" element={<UserScansPage />} />
        <Route path="/user/autofix" element={<UserAutoFixPage />} />
        <Route path="/user/pentesting" element={<UserPentestingPage />} />
        <Route path="/user/notifications" element={<UserNotificationsPage />} />
        <Route path="/user/invites/:projectId" element={<UserInvitePage />} />
        <Route path="/user/integrations" element={<UserIntegrationsPage />} />
        <Route path="/user/profile" element={<UserProfilePage />} />
        <Route path="/user/settings" element={<UserSettingsPage />} />
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </>
  );
}
