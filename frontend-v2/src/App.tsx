import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AdminAuditPage } from "./admin/AdminAuditPage";
import { AdminDashboardPage } from "./admin/AdminDashboardPage";
import { AdminFilesPage } from "./admin/AdminFilesPage";
import { AdminNotificationsPage } from "./admin/AdminNotificationsPage";
import { AdminProfilePage } from "./admin/AdminProfilePage";
import { AdminSecurityPage } from "./admin/AdminSecurityPage";
import { AdminSettingsPage } from "./admin/AdminSettingsPage";
import { AdminShell } from "./admin/AdminShell";
import { AdminUserDetailPage } from "./admin/AdminUserDetailPage";
import { AdminUsersPage } from "./admin/AdminUsersPage";
import { ForgotPage } from "./pages/ForgotPage";
import { LoginPage } from "./pages/LoginPage";
import { ResetPage } from "./pages/ResetPage";
import { RouteTitle } from "./pages/RouteTitle";
import { SharedReportPage } from "./pages/SharedReportPage";
import { SignupPage } from "./pages/SignupPage";
import { UiKitPage } from "./pages/UiKitPage";
import { VerifyPage } from "./pages/VerifyPage";
import { UserDashboardPage } from "./user/UserDashboardPage";
import { UserIntegrationsPage } from "./user/UserIntegrationsPage";
import { UserInvitePage } from "./user/UserInvitePage";
import { UserNewProjectPage } from "./user/UserNewProjectPage";
import { UserNotificationsPage } from "./user/UserNotificationsPage";
import { UserPentestingPage } from "./user/UserPentestingPage";
import { UserProfilePage } from "./user/UserProfilePage";
import { UserProjectDetailPage } from "./user/UserProjectDetailPage";
import { UserProjectsPage } from "./user/UserProjectsPage";
import { UserScanDetailPage } from "./user/UserScanDetailPage";
import { UserScansPage } from "./user/UserScansPage";
import { UserSettingsPage } from "./user/UserSettingsPage";
import { UserShell } from "./user/UserShell";

export function App() {
  return (
    <BrowserRouter>
      <RouteTitle />
      <Routes>
        <Route path="/" element={<LoginPage />} />
        <Route path="/signup" element={<SignupPage />} />
        <Route path="/forgot" element={<ForgotPage />} />
        <Route path="/reset" element={<ResetPage />} />
        <Route path="/verify" element={<VerifyPage />} />
        <Route path="/report/:token" element={<SharedReportPage />} />
        <Route path="/ui-kit" element={<UiKitPage />} />

        {/* Strictly isolated Admin Console */}
        <Route path="/admin" element={<AdminShell />}>
          <Route index element={<AdminDashboardPage />} />
          <Route path="directory" element={<AdminUsersPage />} />
          <Route path="directory/:userId" element={<AdminUserDetailPage />} />
          <Route path="notifications" element={<AdminNotificationsPage />} />
          <Route path="files" element={<AdminFilesPage />} />
          <Route path="audit" element={<AdminAuditPage />} />
          <Route path="security" element={<AdminSecurityPage />} />
          <Route path="profile" element={<AdminProfilePage />} />
          <Route path="settings" element={<AdminSettingsPage />} />
        </Route>

        {/* Strictly isolated User Workspace */}
        <Route path="/user" element={<UserShell />}>
          <Route index element={<UserDashboardPage />} />
          <Route path="projects" element={<UserProjectsPage />} />
          <Route path="projects/new" element={<UserNewProjectPage />} />
          <Route path="projects/:projectId" element={<UserProjectDetailPage />} />
          <Route path="projects/:projectId/scans/:scanId" element={<UserScanDetailPage />} />
          <Route path="scans" element={<UserScansPage />} />
          <Route path="pentesting" element={<UserPentestingPage />} />
          <Route path="notifications" element={<UserNotificationsPage />} />
          <Route path="invites/:projectId" element={<UserInvitePage />} />
          <Route path="integrations" element={<UserIntegrationsPage />} />
          <Route path="profile" element={<UserProfilePage />} />
          <Route path="settings" element={<UserSettingsPage />} />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}

export default App;
