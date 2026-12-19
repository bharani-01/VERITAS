import { Navigate } from "react-router-dom";

/** Consolidated GitHub integration lives inside New Project onboarding & Settings. */
export function UserIntegrationsPage() {
  return <Navigate to="/user/projects/new" replace />;
}
