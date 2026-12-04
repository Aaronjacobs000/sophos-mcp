/**
 * Identity Posture GraphQL API v1 documents (released 03/12/2026): report
 * status and run times per identity provider. Schema:
 * schemas/fusion/identity-posture-v1.graphql.
 *
 * The API reports status, not results; results are Identity Findings.
 * identityPostures documents provider as optional, but the live service
 * answers "missing identity provider id" without one (05/12/2026), so it is
 * always sent. lastRanReportTime works with or without a provider. The
 * deprecated data and summary fields are not selected.
 */

export const IDENTITY_POSTURES = `query FusionIdentityPostures($provider: ID) {
  identityPostures(provider: $provider) {
    providerId
    status
    definition { type description supportedProviderTypes defaultRunInterval }
    metrics { startTime endTime attempts errors }
  }
  lastRanReportTime(provider: $provider)
}`;

export const IDENTITY_LAST_RAN_REPORT_TIME = `query FusionIdentityLastRanReportTime {
  lastRanReportTime
}`;
