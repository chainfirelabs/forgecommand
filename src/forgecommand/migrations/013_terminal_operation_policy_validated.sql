-- Existing early ACP databases constrained terminal decisions to final gate
-- outcomes. Database.migrate rebuilds only that legacy table to permit the
-- controller-owned, non-executable POLICY_VALIDATED state before this marker.

PRAGMA user_version = 13;
