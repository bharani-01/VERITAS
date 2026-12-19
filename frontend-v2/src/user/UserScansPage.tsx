import { Navigate } from "react-router-dom";

/** Scans index redirects into the unified Projects & live scan timeline view. */
export function UserScansPage() {
  return <Navigate to="/user/projects" replace />;
}
