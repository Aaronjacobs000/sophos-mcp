/**
 * Identity GraphQL API v1 documents (released 03/12/2026): identities, one
 * identity, daily risk score history, and identity providers with their
 * health. Schema: schemas/fusion/identity-v1.graphql.
 *
 * Measured on a tenant with ITDR data (05/12/2026): the documented
 * IdentityProvider.license field is not in the live schema (selecting it is
 * an HTTP 400), so it is not selected. riskScoreHistory needs UTC day
 * boundaries and refuses a range over 30 days. riskScoreExplanations is only
 * filled in on the single identity query. identities answered every limit
 * tried up to 5000 with no cap.
 */

/** The fields every identity read selects. riskScore is a 0 to 1 float. */
const IDENTITY_FIELDS = `
      externalId
      provider { id name type }
      displayName
      givenName
      surname
      status
      title
      department
      emails
      userNames
      employeeType
      createdAt
      lastActiveAt
      lastPasswordChangeAt
      isAdmin
      isGuest
      hasMfa
      hasPasswordlessMfa
      primaryMfaMethod
      isCompromised
      isVip
      isCloudOnly
      isAgent
      riskScore
      riskScoreSeverity
      icon
      tags`;

export const IDENTITIES = `query FusionIdentities($input: IdentitiesQuery!) {
  identities(input: $input) {
    total
    identities {${IDENTITY_FIELDS}
    }
  }
}`;

/**
 * One identity, with the risk score explanation only this query fills in,
 * and its VIP record from the Dark Web Intelligence API (null when the
 * identity is not a VIP). vipInfo is keyed by external ID alone and types it
 * String!, where identity types it ID!, so the ID goes in twice.
 */
export const IDENTITY = `query FusionIdentity($id: ID!, $provider: ID, $externalId: String!) {
  identity(id: $id, provider: $provider) {${IDENTITY_FIELDS}
      phoneNumbers
      mfaMethods
      manager
      ingestedAt
      lastUpdated
      country
      region
      city
      usageLocation
      officeLocation
      onPremiseDomainName
      onPremiseSamAccountName
      onPremiseUserPrincipalName
      externalLink
      primaryEntity { label id }
      riskScoreExplanations {
        increases { name score }
        lowers { name score }
        lastUpdatedAt
      }
  }
  vipInfo(externalId: $externalId) {
    identity { externalId provider { id } }
    emails
    phoneNumbers
    socialMedia
    zipCode
  }
}`;

/** Daily risk score aggregates for one identity or service principal, newest first. */
export const RISK_SCORE_HISTORY = `query FusionIdentityRiskScoreHistory($input: RiskScoreHistoryQuery!) {
  riskScoreHistory(input: $input) {
    total
    entries {
      intervalStart
      intervalEnd
      peakScore
      minScore
      avgScore
      percentChange
    }
  }
}`;

/** Identity providers and their health, in one round trip to the same service. */
export const IDENTITY_PROVIDERS = `query FusionIdentityProviders {
  identityProviders {
    id
    name
    type
    status
    primary
    createdAt
    updatedAt
    disabledAt
    expiration
    metadata
  }
  identityProviderHealthStatuses {
    provider
    health
    metadata
    availableDirectorySources { id domainName status }
  }
}`;

/** Only the provider IDs and names, for the posture status read. */
export const IDENTITY_PROVIDER_IDS = `query FusionIdentityProviderIds {
  identityProviders { id name type status }
}`;
