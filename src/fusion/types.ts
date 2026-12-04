/**
 * Response types for the Sophos Fusion GraphQL APIs, limited to the fields the
 * query documents in src/fusion/queries/ select. The full schemas are vendored
 * under schemas/fusion/.
 */

// --- Cases v2 ---

export interface FusionReferenceItem {
  id: string;
  name: string;
  title: string | null;
}

export interface FusionCaseType extends FusionReferenceItem {
  managedBy: "PROVIDER" | "CUSTOMER" | null;
  supportedPrimaryStatusIds: string[];
  supportedPrimaryVerdictIds: string[];
}

export interface FusionCasePrimaryStatus extends FusionReferenceItem {
  isClosed: boolean;
  /** Provider-side statuses are never returned by casePrimaryStatuses; a case can still carry one. */
  isCaseVisibleToCustomers?: boolean;
}

export interface FusionCaseReferenceDataResponse {
  caseTypes: { types: FusionCaseType[] } | null;
  casePrimaryStatuses: { primaryStatuses: FusionCasePrimaryStatus[] } | null;
  casePrimaryVerdicts: { primaryVerdicts: FusionReferenceItem[] } | null;
}

export interface FusionTenantXdrOwnershipResponse {
  tenant: { id: string; centralTenant: { xdrOwnership: string | null } | null } | null;
}

export interface FusionCasePrimaryVerdictsResponse {
  casePrimaryVerdicts: { primaryVerdicts: FusionReferenceItem[] } | null;
}

export interface FusionKeyFindings {
  documentType: "MARKDOWN" | "RICH_TEXT";
  documentVersion: string;
  content: string;
}

export interface FusionCaseLink {
  id: string;
  url: string;
  title: string | null;
  type: string | null;
  reference: string | null;
  isInternal: boolean;
  createdAt: string;
}

/** Fields selected on every case, list and detail. */
export interface FusionCaseSummary {
  id: string;
  shortId: string;
  title: string;
  severity: number;
  type: FusionReferenceItem;
  primaryStatus: FusionCasePrimaryStatus;
  secondaryStatus: FusionReferenceItem | null;
  tags: string[] | null;
  assigneeId: string | null;
  managedBy: "PROVIDER" | "CUSTOMER" | null;
  tenantId: string;
  createdAt: string;
  updatedAt: string;
  closedAt: string | null;
  archivedAt: string | null;
  riskScore: number | null;
}

/** Extra fields selected only by the single-case query. */
export interface FusionCaseDetail extends FusionCaseSummary {
  keyFindings: FusionKeyFindings | null;
  primaryVerdict: FusionReferenceItem | null;
  secondaryVerdict: FusionReferenceItem | null;
  secondaryStatusReason: string[];
  closeReason: string | null;
  closedById: string | null;
  createdById: string;
  updatedById: string;
  contributorIds: string[];
  incidentAdvisorId: string | null;
  ruleId: string | null;
  source: FusionReferenceItem | null;
  links: FusionCaseLink[];
  processingStatus: {
    assets: string | null;
    events: string | null;
    detections: string | null;
  };
  isCreatedByPartner: boolean;
  isCreatedByMDRProvider: boolean;
  detectionsCount: number;
  eventsCount: number;
  assetsCount: number;
}

export interface FusionPageInfo {
  startCursor: string | null;
  endCursor: string | null;
  hasNextPage: boolean;
  hasPreviousPage: boolean;
}

export interface FusionCasesResponse {
  cases: {
    totalCount: number;
    pageInfo: FusionPageInfo;
    cases: FusionCaseSummary[];
  };
}

export interface FusionCaseResponse {
  case: FusionCaseDetail | null;
}

export interface FusionCaseEvidence {
  id: string;
  detectionsEvidenceCount: number;
  detectionsEvidence: Array<{
    detectionId: string;
    createdAt: string;
    createdBy: string | null;
    isGenesis: boolean;
  }> | null;
  eventsEvidenceCount: number;
  eventsEvidence: Array<{
    eventId: string;
    createdAt: string;
    createdBy: string;
    isGenesis: boolean;
  }> | null;
  assetsEvidenceCount: number;
  assetsEvidence: Array<{
    assetId: string;
    createdAt: string;
    createdBy: string | null;
  }> | null;
  searchQueriesEvidenceCount: number;
  searchQueriesEvidence: Array<{
    searchQueryId: string;
    createdAt: string;
    isGenesis: boolean;
  }> | null;
}

export interface FusionCaseEvidenceResponse {
  caseEvidence: FusionCaseEvidence | null;
}

export interface FusionCaseComment {
  id: string;
  authorId: string;
  comment: string;
  createdAt: string;
  updatedAt: string;
  isInternal: boolean;
  /** Group mentions the parser resolved, leading @ kept (for example "@authorized_contacts"). */
  mentionsIds: string[];
  readByIds: string[];
}

export interface FusionCaseCommentsResponse {
  caseComments: {
    totalCount: number;
    totalUnreadCount: number;
    comments: FusionCaseComment[];
  };
}

export interface FusionAddCaseCommentResponse {
  addCaseComment: FusionCaseComment | null;
}

export interface FusionUpdateCaseCommentResponse {
  updateCaseComment: FusionCaseComment | null;
}

export interface FusionDeleteCaseCommentResponse {
  deleteCaseComment: FusionCaseComment | null;
}

export interface FusionCreateCaseResponse {
  createCase: FusionCaseDetail | null;
}

export interface FusionUpdateCaseResponse {
  updateCase: FusionCaseDetail | null;
}

export interface FusionEvidenceMutationResult {
  caseId: string;
  detectionIds: string[] | null;
  eventIds: string[] | null;
  hostIds?: string[] | null;
  assetIds?: string[] | null;
  searchQueries: string[] | null;
}

export interface FusionAddEvidenceResponse {
  addEvidenceToCase: FusionEvidenceMutationResult | null;
}

export interface FusionRemoveEvidenceResponse {
  removeEvidenceFromCase: FusionEvidenceMutationResult | null;
}

export interface FusionCreateCaseLinkResponse {
  createCaseLink: FusionCaseLink | null;
}

export interface FusionUpdateCaseLinkResponse {
  updateCaseLink: FusionCaseLink | null;
}

export interface FusionDeleteCaseLinkResponse {
  deleteCaseLink: FusionCaseLink | null;
}

/** Case files. deleteCaseFile is a soft delete: the row stays with status DELETED and a deletedAt. */
export interface FusionCaseFile {
  id: string;
  caseId: string;
  name: string;
  size: number;
  /** SCHEDULED until the presigned PUT lands, then UPLOADED; DELETED after a soft delete. */
  status: string;
  isEmbedded: boolean;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
  uploadedById: string;
  deletedById: string | null;
  metadata: { contentType: string | null; contentMD5: string | null } | null;
  /** Presigned S3 GET, valid 15 minutes. Only selected when the caller asks for it. */
  downloadURL?: string | null;
}

export interface FusionCaseFilesResponse {
  caseFiles: { totalCount: number; files: FusionCaseFile[] } | null;
}

export interface FusionCaseFileResponse {
  caseFile: FusionCaseFile | null;
}

export interface FusionStartCaseFileUploadResponse {
  startCaseFileUpload: { file: FusionCaseFile; presignedUrl: string } | null;
}

export interface FusionDeleteCaseFileResponse {
  deleteCaseFile: FusionCaseFile | null;
}

export interface FusionSplitCaseResponse {
  splitCase: {
    caseId: string;
    destinationCaseId: string;
    detectionIds: string[];
    eventIds: string[];
    searchQueries: string[];
    fileIds: string[];
  } | null;
}

export interface FusionMergeCaseResponse {
  mergeCase: {
    targetCaseId: string;
    sourceCaseIds: string[];
    /** Job handle: the evidence association is asynchronous (landed within about 4 s in testing). */
    processingEventId: string;
  } | null;
}

// --- Detections v2 (the case summary's batched lookup and the QL search) ---

export interface FusionTimestamp {
  seconds: number;
  nanos: number;
}

export interface FusionDetectionEntity {
  display_name: string;
  subtype: string;
  identifiers: string[];
}

export interface FusionDetectionRecord {
  id: string;
  status: string | null;
  resolution_reason: string | null;
  attack_technique_ids: string[] | null;
  sensor_types: string[] | null;
  tags: string[] | null;
  metadata: {
    title: string | null;
    description: string | null;
    /** 0 to 1. Not the Classic REST 0 to 10 scale and not the case 2 to 10 scale. */
    severity: number | null;
    confidence: number | null;
    origin: string | null;
    created_at: FusionTimestamp | null;
    first_seen_at: FusionTimestamp | null;
    creator: {
      detector: { detector_id: string | null; detector_name: string | null } | null;
    } | null;
  } | null;
  enrichment_details: Array<{
    mitre_attack_info: {
      technique_id: string | null;
      technique: string | null;
      tactics: string[] | null;
    } | null;
  }> | null;
  source_entities: FusionDetectionEntity[] | null;
  target_entities: FusionDetectionEntity[] | null;
  event_ids: Array<{ id: string }> | null;
}

export interface FusionDetectionsByIdResponse {
  detectionRetrieveById: {
    alerts: {
      total_results: number | null;
      list: FusionDetectionRecord[] | null;
    } | null;
  } | null;
}

export interface FusionDetectionSearchResponse {
  detectionSearch: {
    status: string | null;
    reason: string | null;
    search_id: string | null;
    alerts: {
      total_results: number | null;
      next_offset: number | null;
      list: FusionDetectionRecord[] | null;
    } | null;
  } | null;
}

// --- Search GraphQL API v1 ---

export interface FusionHostnameMapping {
  hostname: string;
  hostIds: string[];
}

export interface FusionSearchPartition {
  urn: string;
  searchURN: string;
  schemaType: string | null;
  status: "WAITING" | "IN_PROGRESS" | "SUCCEEDED" | "FAILED" | "CANCELED";
  overThreshold: boolean;
  errors: string[];
  createTime: string;
  startTime: string | null;
  endTime: string | null;
  expireTime: string;
}

export interface FusionSearch {
  urn: string;
  status: "QUEUED" | "IN_PROGRESS" | "COMPLETE";
  overThreshold: boolean;
  errors: string[];
  outcome: {
    success: "UNKNOWN" | "ALL" | "PARTIAL" | "NONE";
    errors: Array<{ urn: string; errors: string[] }>;
  };
  queryText: string;
  searchPartitions: FusionSearchPartition[];
  createTime: string;
  startTime: string | null;
  endTime: string | null;
  expireTime: string;
  metadata: Record<string, unknown> | null;
  hostnameMappings: FusionHostnameMapping[] | null;
}

export interface FusionSearchResultPage {
  values: Array<Record<string, unknown>> | null;
  totals: {
    total: { value: number } | null;
    subtotals: Array<{ schemaType: string; value: number }> | null;
  } | null;
  nextCursor: string | null;
  previousCursor: string | null;
  hostnameMappings: FusionHostnameMapping[] | null;
  fields?: Array<{
    name: string;
    baseType: string;
    logicalType: string | null;
    enumValues: string[] | null;
    originSchemaTypes: string[];
  }>;
}

// --- AI Defense Policy v1 and Activity v1 ---

/**
 * A policy as the AI Defense documents select it. The tools pass policies
 * through as the API returned them, so only the fields the code reads are typed.
 */
export interface AiDefensePolicy {
  id: string;
  name: string;
  kind: "TENANT" | "TENANT_BASE";
  origin: "CUSTOM" | "BUILT_IN" | "PARTNER";
  state: "ENABLED" | "DISABLED";
  enforcementStatus: string;
  rank: number;
  version: number | string;
  [field: string]: unknown;
}

export interface AiDefensePageInfo {
  hasNextPage: boolean;
  endCursor: string | null;
}

export interface AiDefensePoliciesResponse {
  policies: {
    totalCount: number;
    enabledCount: number;
    failedCount: number;
    pageInfo: AiDefensePageInfo;
    policies: AiDefensePolicy[];
  };
}

export interface AiDefenseOffsetPage {
  totalCount: number;
  offset: number;
  limit: number;
  hasNextPage: boolean;
  entries: Array<Record<string, unknown>>;
}

export interface AiDefenseActivitiesResponse {
  activities: {
    totalCount: number;
    pageInfo: AiDefensePageInfo;
    activities: Array<Record<string, unknown>>;
  };
}

export interface AiDefenseTenantSettings {
  onboarding: { status: "NOT_STARTED" | "IN_PROGRESS" | "COMPLETED"; selections: Record<string, unknown> | null };
  [field: string]: unknown;
}

// --- Identity, Identity Findings, Identity Posture and Dark Web Intelligence v1 ---

export interface FusionIdentity {
  externalId: string;
  provider: { id: string; name?: string; type?: string } | null;
  displayName: string;
  givenName?: string;
  surname?: string;
  status: string;
  title?: string | null;
  department?: string | null;
  emails?: string[];
  userNames?: string[];
  employeeType?: string | null;
  createdAt?: string | null;
  lastActiveAt?: string | null;
  lastPasswordChangeAt?: string | null;
  isAdmin: boolean;
  isGuest: boolean;
  hasMfa: boolean;
  hasPasswordlessMfa: boolean;
  primaryMfaMethod?: string;
  isCompromised: boolean;
  isVip: boolean;
  isCloudOnly: boolean;
  isAgent: boolean;
  /** 0 to 1 */
  riskScore?: number | null;
  riskScoreSeverity: string;
  icon: string;
  tags?: string[];
}

export interface FusionIdentityDetail extends FusionIdentity {
  phoneNumbers?: string[];
  mfaMethods?: string[];
  manager?: string | null;
  ingestedAt?: string;
  lastUpdated?: string;
  country?: string | null;
  region?: string | null;
  city?: string | null;
  usageLocation?: string | null;
  officeLocation?: string | null;
  onPremiseDomainName?: string | null;
  onPremiseSamAccountName?: string | null;
  onPremiseUserPrincipalName?: string | null;
  externalLink?: string | null;
  primaryEntity?: { label: string; id: string } | null;
  riskScoreExplanations?: {
    increases: Array<{ name: string; score: number }>;
    lowers: Array<{ name: string; score: number }>;
    lastUpdatedAt?: string | null;
  } | null;
}

export interface FusionIdentityVip {
  identity: { externalId: string; provider: { id: string } | null } | null;
  emails?: string[];
  phoneNumbers?: string[];
  socialMedia?: string[];
  zipCode?: string | null;
}

export interface FusionIdentitiesResponse {
  identities: { total: number; identities: FusionIdentity[] };
}

export interface FusionIdentityResponse {
  identity: FusionIdentityDetail | null;
  vipInfo: FusionIdentityVip | null;
}

export interface FusionRiskScoreHistoryResponse {
  riskScoreHistory: {
    total: number;
    entries: Array<{
      intervalStart: string;
      intervalEnd: string;
      peakScore: number;
      minScore: number;
      avgScore: number;
      percentChange: number | null;
    }>;
  };
}

export interface FusionIdentityProvider {
  id: string;
  name: string;
  type: string;
  status: string;
  primary?: boolean;
  createdAt?: string;
  updatedAt?: string;
  disabledAt?: string | null;
  expiration?: string | null;
  metadata?: Record<string, unknown> | null;
}

export interface FusionIdentityProviderHealth {
  provider: string;
  health: string;
  metadata?: Record<string, unknown> | null;
  availableDirectorySources?: Array<{ id: string; domainName: string; status: string }> | null;
}

export interface FusionIdentityProvidersResponse {
  identityProviders: FusionIdentityProvider[] | null;
  identityProviderHealthStatuses: FusionIdentityProviderHealth[] | null;
}

export interface FusionFindingReference {
  type: string;
  id: string;
  derivedType: string;
  displayName?: string | null;
}

export interface FusionIdentityFinding {
  id: string;
  status: string;
  /** 0 to 1 */
  severity: number;
  severityLabel: string;
  confidenceScore: number;
  isNew: boolean;
  firstSeen: string;
  lastSeen: string;
  lastModified: string;
  closedAt?: string | null;
  statusComments?: string | null;
  primaryReference: FusionFindingReference | null;
  source?: { type: string; id: string } | null;
  caseIDs?: string[];
  detectionIDs?: string[];
  check?: {
    id: string;
    title: string;
    category?: string;
    severityLabel?: string;
    providerType?: string;
    description?: string;
    details?: string | null;
    risk?: string | null;
    remediation?: string;
    references?: string[];
    tags?: string[];
    recommendedValue?: string | null;
    defaultValue?: string | null;
  } | null;
}

export interface FusionIdentityFindingDetail extends FusionIdentityFinding {
  otherReferences?: FusionFindingReference[];
  result?: string | null;
  checkVersion?: string;
}

export interface FusionIdentityFindingsResponse {
  findings: { total: number; findings: FusionIdentityFinding[] };
}

export interface FusionIdentityFindingResponse {
  finding: FusionIdentityFindingDetail | null;
  findingHistory: {
    total: number;
    history: Array<{
      id: number;
      oldStatus: string | null;
      newStatus: string;
      diff: unknown;
      updatedBy: { id: string } | null;
      createdAt: string;
    }>;
  } | null;
}

export interface FusionIdentityFindingStatus {
  id: string;
  status: string;
  statusComments?: string | null;
  lastModified?: string;
  closedAt?: string | null;
  check?: { title: string } | null;
  primaryReference?: { displayName?: string | null } | null;
}

export interface FusionIdentityRiskTrendResponse {
  findingOverallRisk: {
    risk: number;
    label: string;
    findingCount: number;
    percentChange: number;
    calculatedAt: string;
  } | null;
  findingOverallRiskOverTime: {
    entries: Array<{ intervalStart: string; intervalEnd: string; risk: number; label: string; findingCount: number }>;
  } | null;
}

export interface FusionIdentityPostureReport {
  providerId: string;
  status: string;
  definition: { type: string; description: string; supportedProviderTypes: string[]; defaultRunInterval: string };
  metrics: { startTime: string | null; endTime: string | null; attempts: number | null; errors: string[] };
}

export interface FusionIdentityBreach {
  thirdpartyId: string;
  username: string;
  domain: string;
  isActive: boolean;
  plaintextPassword: boolean;
  hashPassword: boolean;
  date?: string | null;
  publishDate: string;
  inactiveAt?: string | null;
  identity: { externalId: string; provider: { id: string } | null } | null;
  source: {
    id: string;
    source: string;
    title: string;
    description: string;
    breachDate?: string | null;
    leakedDate?: string | null;
  } | null;
}

export interface FusionIdentityBreachesResponse {
  breaches: { total: number; breaches: FusionIdentityBreach[] };
}
