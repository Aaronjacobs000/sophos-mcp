/**
 * Dark Web Intelligence GraphQL API v1 documents (released 03/12/2026, the
 * identity-compromise schema): credential breaches and VIP records. Schema:
 * schemas/fusion/identity-compromise-v1.graphql.
 *
 * Breach.maskedPassword is never selected: the tools do not return any part
 * of a leaked password. breaches answers up to 500 rows a page (documented;
 * a larger limit is cut to 500). identityIDs takes identity external IDs.
 * The VIP writes need the Identity Detection and Response service: a tenant
 * without it gets "does not have any required services" (05/12/2026).
 */

export const IDENTITY_BREACHES = `query FusionIdentityBreaches($query: BreachesQuery!, $sorting: BreachesSorting!, $paging: BreachesPaging!) {
  breaches(query: $query, sorting: $sorting, paging: $paging) {
    total
    breaches {
      thirdpartyId
      username
      domain
      isActive
      plaintextPassword
      hashPassword
      date
      publishDate
      inactiveAt
      identity { externalId provider { id } }
      source { id source title description breachDate leakedDate }
    }
  }
}`;

const VIP_FIELDS = `
    identity { externalId provider { id } }
    emails
    phoneNumbers
    socialMedia
    zipCode`;

export const IDENTITY_VIP = `query FusionIdentityVip($externalId: String!) {
  vipInfo(externalId: $externalId) {${VIP_FIELDS}
  }
}`;

export const UPSERT_IDENTITY_VIP = `mutation FusionUpsertIdentityVip($vip: VIPInput!) {
  upsertVIP(vip: $vip)
}`;

export const DELETE_IDENTITY_VIP = `mutation FusionDeleteIdentityVip($externalId: String!) {
  deleteVIP(externalId: $externalId)
}`;
