/**
 * Identity Findings GraphQL API v1 documents (released 03/12/2026): the
 * findings list, one finding with its history, the tenant's overall identity
 * risk now and over time, and setFindingStatus. Schema:
 * schemas/fusion/identity-findings-v1.graphql.
 *
 * Measured on a tenant with ITDR data (05/12/2026): every documented field
 * selected here is live. A finding's result is a JSON string, and for a
 * credential leak it carries a masked_password key, so the list never
 * selects result and the single read strips that key (src/fusion/identity.ts).
 * findingOverallRisk on a tenant with no identity findings is an error (a null
 * calculatedAt the schema does not allow), not an empty answer.
 * setFindingStatus to the status the finding already has is an error
 * ("finding not found or status already set").
 */

/** The fields every finding read selects. severity is a 0 to 1 float. */
const FINDING_FIELDS = `
      id
      status
      severity
      severityLabel
      confidenceScore
      isNew
      firstSeen
      lastSeen
      lastModified
      closedAt
      statusComments
      primaryReference { type id derivedType displayName }
      source { type id }
      caseIDs
      detectionIDs`;

export const IDENTITY_FINDINGS = `query FusionIdentityFindings($query: FindingsQuery!, $sorting: FindingsSorting!, $paging: FindingsPaging!) {
  findings(query: $query, sorting: $sorting, paging: $paging) {
    total
    findings {${FINDING_FIELDS}
      check { id title category severityLabel providerType }
    }
  }
}`;

/** One finding, its check in full, its result, and its status history. Both root fields are in the findings service. */
export const IDENTITY_FINDING = `query FusionIdentityFinding($id: ID!) {
  finding(id: $id) {${FINDING_FIELDS}
      otherReferences { type id derivedType displayName }
      result
      checkVersion
      check {
        id
        title
        description
        details
        risk
        remediation
        category
        severityLabel
        providerType
        references
        tags
        recommendedValue
        defaultValue
      }
  }
  findingHistory(id: $id) {
    total
    history {
      id
      oldStatus
      newStatus
      diff
      updatedBy { id }
      createdAt
    }
  }
}`;

/** Status only, for the write's before and after reads. */
export const IDENTITY_FINDING_STATUS = `query FusionIdentityFindingStatus($id: ID!) {
  finding(id: $id) {
    id
    status
    statusComments
    lastModified
    closedAt
    check { title }
    primaryReference { displayName }
  }
}`;

/**
 * The tenant's identity risk now and over time. With no time range the
 * service returns the last 30 days, one entry a day (05/12/2026).
 */
export const IDENTITY_RISK_TREND = `query FusionIdentityRiskTrend($timeRange: FindingRiskOverTimeInput!, $source: FindingSourceInput) {
  findingOverallRisk(module: IDENTITY, source: $source) {
    risk
    label
    findingCount
    percentChange
    calculatedAt
  }
  findingOverallRiskOverTime(module: IDENTITY, timeRange: $timeRange, source: $source) {
    entries {
      intervalStart
      intervalEnd
      risk
      label
      findingCount
    }
  }
}`;

export const SET_IDENTITY_FINDING_STATUS = `mutation FusionSetIdentityFindingStatus($id: ID!, $status: FindingStatus!, $reason: String) {
  setFindingStatus(id: $id, status: $status, reason: $reason) {
    id
    status
    statusComments
    lastModified
    closedAt
  }
}`;
