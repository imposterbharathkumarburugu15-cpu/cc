import { z } from 'zod';

export const LanguageCodeSchema = z.enum([
  'en',
  'hi',
  'bn',
  'mixed',
  'unknown',
]);
export type LanguageCode = z.infer<typeof LanguageCodeSchema>;

export const UILanguageSchema = z.enum(['en', 'hi', 'bn']);
export type UILanguage = z.infer<typeof UILanguageSchema>;

export const UrgencyLevelSchema = z.enum(['Critical', 'High', 'Medium', 'Low']);
export type UrgencyLevel = z.infer<typeof UrgencyLevelSchema>;

export const VerificationStatusSchema = z.enum([
  'pending',
  'needs_verification',
  'confirmed',
  'edited',
  'rejected',
  'escalated',
]);
export type VerificationStatus = z.infer<typeof VerificationStatusSchema>;

export const VerifyActionTypeSchema = z.enum([
  'confirm',
  'edit',
  'reject',
  'escalate',
  'link',
]);
export type VerifyActionType = z.infer<typeof VerifyActionTypeSchema>;

export const UserRoleSchema = z.enum([
  'admin',
  'supervisor',
  'operator',
  'analyst',
  'ingest_gateway',
]);
export type UserRole = z.infer<typeof UserRoleSchema>;

export const DataOriginBadgeSchema = z.enum([
  'live',
  'demo',
  'simulated',
  'proposed',
]);
export type DataOriginBadge = z.infer<typeof DataOriginBadgeSchema>;

export const CoordinatesSchema = z.object({
  lat: z.number(),
  lng: z.number(),
});
export type Coordinates = z.infer<typeof CoordinatesSchema>;

export const PIITypeSchema = z.enum([
  'phone',
  'email',
  'aadhaar_id',
  'pan_id',
  'personal_name',
]);
export type PIIType = z.infer<typeof PIITypeSchema>;

export const PIIMaskingMetadataSchema = z.object({
  hasPII: z.boolean(),
  redactedCount: z.number().int().min(0),
  types: z.array(PIITypeSchema),
});
export type PIIMaskingMetadata = z.infer<typeof PIIMaskingMetadataSchema>;

export const SecurityFlagsSchema = z.object({
  promptInjectionDetected: z.boolean(),
  injectionPatterns: z.array(z.string()),
  prankSuspected: z.boolean(),
  spamSuspected: z.boolean(),
  xssSanitized: z.boolean(),
  reasons: z.array(z.string()),
});
export type SecurityFlags = z.infer<typeof SecurityFlagsSchema>;

export const MediaModalitySchema = z.enum(['image', 'audio', 'video']);
export type MediaModality = z.infer<typeof MediaModalitySchema>;

export const SampledVideoFrameSchema = z.object({
  offsetSec: z.number().min(0),
  mimeType: z.enum(['image/jpeg', 'image/png', 'image/webp']),
  base64Data: z.string(),
});
export type SampledVideoFrame = z.infer<typeof SampledVideoFrameSchema>;

export const MediaMetadataSchema = z.object({
  durationSec: z.number().min(0).optional(),
  width: z.number().int().min(1).optional(),
  height: z.number().int().min(1).optional(),
  frameCountSampled: z.number().int().min(0).optional(),
  clientTranscript: z.string().max(2500).optional(),
});
export type MediaMetadata = z.infer<typeof MediaMetadataSchema>;

export const MediaAttachmentInputSchema = z.object({
  id: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9_-]{1,64}$/, 'Attachment id must match [A-Za-z0-9_-]{1,64}')
    .optional(),
  modality: MediaModalitySchema,
  filename: z.string().max(255),
  mimeType: z.string().max(100),
  sizeBytes: z.number().int().min(1).max(26_214_400),
  sha256: z.string().optional(),
  storageUri: z.string().optional(),
  base64Data: z.string().optional(),
  sampledFrames: z.array(SampledVideoFrameSchema).max(4).optional(),
  metadata: MediaMetadataSchema.optional(),
});
export type MediaAttachmentInput = z.infer<typeof MediaAttachmentInputSchema>;

export const MediaAnalysisResultSchema = z.object({
  modality: MediaModalitySchema,
  status: z.enum(['analyzed', 'unavailable', 'metadata_only', 'skipped']),
  provider: z.string(),
  visibleObservations: z.array(z.string()).default([]),
  uncertainObservations: z.array(z.string()).default([]),
  transcript: z.string().nullable().default(null),
  transcriptUncertain: z.boolean().default(false),
  disclaimer: z.string(),
});
export type MediaAnalysisResult = z.infer<typeof MediaAnalysisResultSchema>;

export const UncertaintySchema = z.object({
  level: z.enum(['low', 'medium', 'high']),
  reasons: z.array(z.string()),
  missingFields: z.array(z.string()),
});
export type Uncertainty = z.infer<typeof UncertaintySchema>;

export const FieldEvidenceMapSchema = z.record(z.string(), z.string());
export type FieldEvidenceMap = z.infer<typeof FieldEvidenceMapSchema>;

export const KnowledgeItemSchema = z.object({
  id: z.string(),
  category: z.enum([
    'gazetteer',
    'boundary',
    'shelter',
    'hospital',
    'infrastructure',
    'advisory',
  ]),
  title: z.string(),
  canonicalLocation: z.string().nullable(),
  coordinates: CoordinatesSchema.nullable(),
  summary: z.string(),
  sourceRef: z.string(),
  verifiedAt: z.string(),
  staleAfterDays: z.number().int().min(1),
  isStale: z.boolean(),
  similarityScore: z.number().min(0).max(1),
  distanceKm: z.number().min(0).nullable(),
  claimDistinction: z.literal('retrieved_official_fact'),
});
export type KnowledgeItem = z.infer<typeof KnowledgeItemSchema>;
export type RetrievedKnowledgeItem = KnowledgeItem;

export const InjuryStatusSchema = z.enum([
  'unknown',
  'reported',
  'none_reported',
]);
export type InjuryStatus = z.infer<typeof InjuryStatusSchema>;

export const ConfidenceSourceSchema = z.enum([
  'model_reported',
  'deterministic_rule',
  'unavailable',
]);
export type ConfidenceSource = z.infer<typeof ConfidenceSourceSchema>;

export const ExtractedIncidentFieldsSchema = z.object({
  language: LanguageCodeSchema,
  location: z.string().nullable(),
  locationVerified: z.boolean(),
  coordinates: CoordinatesSchema.nullable(),
  peopleCount: z.number().int().min(1).nullable(),
  injuries: z.array(z.string()).nullable(),
  resourcesNeeded: z.array(z.string()),
  urgency: UrgencyLevelSchema,
  confidence: z.number().min(0).max(1),
  reason: z.string().min(1),
  hazardType: z.string().optional(),
  injuryStatus: InjuryStatusSchema.optional(),
  fieldEvidence: FieldEvidenceMapSchema.optional(),
  uncertainty: UncertaintySchema.optional(),
  confidenceSource: ConfidenceSourceSchema.optional(),
  mediaAnalyses: z.array(MediaAnalysisResultSchema).optional(),
  retrievedKnowledge: z.array(KnowledgeItemSchema).optional(),
  contradictions: z.array(z.string()).optional(),
});
export type ExtractedIncidentFields = z.infer<
  typeof ExtractedIncidentFieldsSchema
>;

export const LLMExtractionOutputSchema = z.object({
  language: LanguageCodeSchema,
  location: z.string().nullable(),
  peopleCount: z.number().int().min(1).nullable(),
  injuries: z.array(z.string()).nullable(),
  resourcesNeeded: z.array(z.string()),
  urgency: UrgencyLevelSchema,
  confidence: z.number().min(0).max(1),
  reason: z.string().min(1),
  prankOrInjectionSuspected: z.boolean(),
  hazardType: z.string().optional(),
  fieldEvidence: FieldEvidenceMapSchema.optional(),
});
export type LLMExtractionOutput = z.infer<typeof LLMExtractionOutputSchema>;

export const ResourceInventoryStatusSchema = z.enum([
  'available',
  'limited',
  'deployed',
  'offline',
]);
export type ResourceInventoryStatus = z.infer<
  typeof ResourceInventoryStatusSchema
>;

export const ResourceSuggestionSchema = z.object({
  priority: z.number().int().min(1),
  teamType: z.string().min(1),
  resources: z.array(z.string()),
  rationale: z.string().min(1),
  requiresOperatorApproval: z.literal(true),
  resourceId: z.string().optional(),
  distanceKm: z.number().min(0).nullable().optional(),
  availableUnits: z.number().int().min(0).nullable().optional(),
  inventoryStatus: ResourceInventoryStatusSchema.optional(),
});
export type ResourceSuggestion = z.infer<typeof ResourceSuggestionSchema>;

export const PipelineStageTraceSchema = z.object({
  agent: z.enum(['Extractor', 'Prioritizer', 'Deduper', 'Planner', 'Auditor']),
  /**
   * Execution order of the stage at runtime (Extractor 1, Auditor 2,
   * Prioritizer 3, Planner 4, Deduper 5). The pipelineTrace array itself
   * keeps the canonical order documented in the README; consumers that
   * need execution order sort by this field.
   */
  step: z.number().int().min(1).max(5),
  promptVersion: z.string(),
  mode: z.enum(['gemini', 'deterministic', 'fallback']),
  durationMs: z.number().min(0),
  summary: z.string(),
  warnings: z.array(z.string()),
});
export type PipelineStageTrace = z.infer<typeof PipelineStageTraceSchema>;

export const AgentStageTraceSchema = z.object({
  step: z.number().int().min(1),
  agent: z.string().min(1),
  status: z.enum(['completed', 'skipped', 'degraded', 'fallback', 'error']),
  durationMs: z.number().min(0),
  provider: z.string().optional(),
  modelId: z.string().optional(),
  summary: z.string(),
  warnings: z.array(z.string()).default([]),
});
export type AgentStageTrace = z.infer<typeof AgentStageTraceSchema>;

export const AuditResultSchema = z.object({
  passed: z.boolean(),
  hallucinationDetected: z.boolean(),
  hallucinatedFields: z.array(z.string()),
  correctionsApplied: z.array(z.string()),
  auditNotes: z.string(),
});
export type AuditResult = z.infer<typeof AuditResultSchema>;

export const MergedReportSourceSchema = z.object({
  reportId: z.string(),
  maskedText: z.string(),
  receivedAt: z.string(),
  language: LanguageCodeSchema,
});
export type MergedReportSource = z.infer<typeof MergedReportSourceSchema>;

export const IncidentRecordSchema = z.object({
  id: z.string(),
  createdAt: z.string(),
  updatedAt: z.string(),
  maskedText: z.string(),
  piiMetadata: PIIMaskingMetadataSchema,
  securityFlags: SecurityFlagsSchema,
  extracted: ExtractedIncidentFieldsSchema,
  priorityScore: z.number().min(0).max(100),
  needsVerification: z.boolean(),
  verificationReasons: z.array(z.string()),
  verificationStatus: VerificationStatusSchema,
  operatorNotes: z.string().nullable(),
  clusterId: z.string(),
  mergedCount: z.number().int().min(1),
  mergedSources: z.array(MergedReportSourceSchema),
  suggestedPlan: z.object({
    advisoryNotice: z.string(),
    suggestions: z.array(ResourceSuggestionSchema),
  }),
  pipelineTrace: z.array(PipelineStageTraceSchema),
  audit: AuditResultSchema,
  pipelineMode: z.enum(['gemini', 'fallback']),
  hazardType: z.string().optional(),
  dataOrigin: DataOriginBadgeSchema.optional(),
  linkedIncidentIds: z.array(z.string()).optional(),
  escalationReason: z.string().nullable().optional(),
  mediaAttachments: z.array(MediaAttachmentInputSchema).optional(),
  agentTraces: z.array(AgentStageTraceSchema).optional(),
  reportId: z.string().optional(),
});
export type IncidentRecord = z.infer<typeof IncidentRecordSchema>;

export const TriageSourceSchema = z.enum([
  'manual',
  'bulk',
  'voice',
  'simulate',
  'media',
]);
export type TriageSource = z.infer<typeof TriageSourceSchema>;

export const TriageMessageInputSchema = z.object({
  id: z.string().optional(),
  text: z.string().trim().min(1).max(2500),
  timestamp: z.string().datetime({ offset: true }).optional(),
  source: TriageSourceSchema.optional(),
  attachments: z.array(MediaAttachmentInputSchema).max(4).optional(),
  idempotencyKey: z.string().max(128).optional(),
  languageHint: LanguageCodeSchema.optional(),
});
export type TriageMessageInput = z.infer<typeof TriageMessageInputSchema>;

const SingleTriageInputSchema = z.object({
  text: z.string().trim().min(1).max(2500),
  timestamp: z.string().datetime({ offset: true }).optional(),
  source: TriageSourceSchema.optional(),
  attachments: z.array(MediaAttachmentInputSchema).max(4).optional(),
  idempotencyKey: z.string().max(128).optional(),
  languageHint: LanguageCodeSchema.optional(),
});

const BatchTriageInputSchema = z.object({
  messages: z.array(TriageMessageInputSchema).min(1).max(50),
  idempotencyKey: z.string().max(128).optional(),
});

export const TriageRequestSchema = z
  .union([BatchTriageInputSchema, SingleTriageInputSchema])
  .transform((val): { messages: TriageMessageInput[]; idempotencyKey?: string } =>
    'messages' in val
      ? { messages: val.messages, idempotencyKey: val.idempotencyKey }
      : {
          messages: [
            {
              text: val.text,
              timestamp: val.timestamp,
              source: val.source,
              attachments: val.attachments,
              idempotencyKey: val.idempotencyKey,
              languageHint: val.languageHint,
            },
          ],
          idempotencyKey: val.idempotencyKey,
        },
  );
export type TriageRequest = z.infer<typeof TriageRequestSchema>;

export const VerifyActionSchema = z
  .object({
    action: VerifyActionTypeSchema,
    operatorNotes: z.string().max(1000).optional(),
    edits: z
      .object({
        location: z.string().max(200).nullable().optional(),
        peopleCount: z.number().int().min(1).max(10000).nullable().optional(),
        injuries: z.array(z.string().max(100)).nullable().optional(),
        resourcesNeeded: z.array(z.string().max(100)).optional(),
        urgency: UrgencyLevelSchema.optional(),
        reason: z.string().max(500).optional(),
      })
      .optional(),
    targetIncidentId: z.string().trim().min(1).max(128).optional(),
    linkedIncidentIds: z
      .array(z.string().trim().min(1).max(128))
      .max(25)
      .optional(),
    escalationReason: z.string().max(500).optional(),
  })
  .superRefine((val, ctx) => {
    if (
      val.action === 'link' &&
      !val.targetIncidentId &&
      (!val.linkedIncidentIds || val.linkedIncidentIds.length === 0)
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message:
          'targetIncidentId or non-empty linkedIncidentIds is required when action is link',
        path: ['targetIncidentId'],
      });
    }
  });
export type VerifyAction = z.infer<typeof VerifyActionSchema>;

export const PerLanguageMetricSchema = z.object({
  total: z.number().int().min(0),
  urgencyAccuracy: z.number().min(0).max(1),
  languageAccuracy: z.number().min(0).max(1),
  hallucinationRate: z.number().min(0).max(1),
});
export type PerLanguageMetric = z.infer<typeof PerLanguageMetricSchema>;

export const FieldEvaluationMetricSchema = z.object({
  precision: z.number().min(0).max(1),
  recall: z.number().min(0).max(1),
  f1: z.number().min(0).max(1),
});
export type FieldEvaluationMetric = z.infer<typeof FieldEvaluationMetricSchema>;

export const TrustMetricsReportSchema = z.object({
  totalCases: z.number().int().min(0),
  hallucinationRate: z.number().min(0).max(1),
  hallucinatedCount: z.number().int().min(0),
  auditorInterceptions: z.number().int().min(0),
  urgencyAccuracy: z.number().min(0).max(1),
  languageAccuracy: z.number().min(0).max(1),
  locationPresenceAccuracy: z.number().min(0).max(1),
  criticalHighPrecision: z.number().min(0).max(1),
  criticalHighRecall: z.number().min(0).max(1),
  criticalHighF1: z.number().min(0).max(1),
  needsVerificationPrecision: z.number().min(0).max(1),
  falseMergeCount: z.number().int().min(0),
  falseMergeRate: z.number().min(0).max(1),
  prankAndInjectionDetectionRate: z.number().min(0).max(1),
  perLanguage: z.object({
    en: PerLanguageMetricSchema,
    hi: PerLanguageMetricSchema,
    bn: PerLanguageMetricSchema,
    mixed: PerLanguageMetricSchema,
  }),
  mode: z.enum(['deterministic', 'live']),
  evaluatedAt: z.string(),
  unsupportedClaimRate: z.number().min(0).max(1).optional(),
  duplicatePrecision: z.number().min(0).max(1).optional(),
  duplicateRecall: z.number().min(0).max(1).optional(),
  p50LatencyMs: z.number().min(0).optional(),
  p95LatencyMs: z.number().min(0).optional(),
  costPerReportUsd: z.number().min(0).optional(),
  modelFailureRate: z.number().min(0).max(1).optional(),
  modelId: z.string().optional(),
  promptVersion: z.string().optional(),
  fieldMetrics: z
    .object({
      location: FieldEvaluationMetricSchema,
      people: FieldEvaluationMetricSchema,
      injuries: FieldEvaluationMetricSchema,
      urgency: FieldEvaluationMetricSchema,
    })
    .optional(),
});
export type TrustMetricsReport = z.infer<typeof TrustMetricsReportSchema>;

export const QueueStatsSchema = z.object({
  total: z.number().int().min(0),
  pendingVerification: z.number().int().min(0),
  critical: z.number().int().min(0),
  high: z.number().int().min(0),
  medium: z.number().int().min(0),
  low: z.number().int().min(0),
  verifiedLocated: z.number().int().min(0),
  unverifiedOrUnlocated: z.number().int().min(0),
  rejected: z.number().int().min(0),
  mergedReports: z.number().int().min(0),
  escalated: z.number().int().min(0).optional(),
});
export type QueueStats = z.infer<typeof QueueStatsSchema>;

export const EvalTestCaseSchema = z.object({
  id: z.string(),
  text: z.string(),
  description: z.string(),
  expectedLanguage: LanguageCodeSchema,
  expectedUrgency: UrgencyLevelSchema,
  expectedLocationPresent: z.boolean(),
  expectedCanonicalLocation: z.string().nullable(),
  expectedPeoplePresent: z.boolean(),
  expectedInjuriesPresent: z.boolean(),
  expectedNeedsVerification: z.boolean(),
  expectedPrankOrSuspicious: z.boolean(),
  expectedHasPII: z.boolean(),
  clusterGroup: z.string().nullable(),
  modality: MediaModalitySchema.optional(),
  expectedContradiction: z.boolean().optional(),
});
export type EvalTestCase = z.infer<typeof EvalTestCaseSchema>;

export const SimulateNightEventSchema = z.object({
  id: z.string(),
  timeLabel: z.string(),
  timestamp: z.string(),
  channel: z.enum(['WhatsApp', 'SMS', 'Helpline', 'Twitter/X', 'Voice Note']),
  languageTag: z.string(),
  text: z.string(),
  operatorHint: z.string(),
  attachments: z.array(MediaAttachmentInputSchema).optional(),
});
export type SimulateNightEvent = z.infer<typeof SimulateNightEventSchema>;

export const ResourceInventoryItemSchema = z.object({
  id: z.string(),
  unitName: z.string(),
  teamType: z.string(),
  category: z.enum([
    'rescue_boat',
    'ambulance',
    'medical_team',
    'power_crew',
    'road_crew',
    'relief_kit',
    'shelter',
  ]),
  baseLocation: z.string(),
  coordinates: CoordinatesSchema,
  totalUnits: z.number().int().min(0),
  availableUnits: z.number().int().min(0),
  status: ResourceInventoryStatusSchema,
});
export type ResourceInventoryItem = z.infer<typeof ResourceInventoryItemSchema>;

export const ModelRunRecordSchema = z.object({
  id: z.string(),
  reportId: z.string().nullable(),
  stage: z.string(),
  provider: z.string(),
  modelId: z.string(),
  promptVersion: z.string(),
  modality: z.enum(['text', 'image', 'audio', 'video', 'embedding']),
  status: z.enum(['success', 'fallback', 'error', 'circuit_open', 'rate_limited']),
  latencyMs: z.number().min(0),
  inputTokens: z.number().int().min(0).nullable(),
  outputTokens: z.number().int().min(0).nullable(),
  estimatedCostUsd: z.number().min(0).nullable(),
  errorReason: z.string().nullable(),
  createdAt: z.string(),
});
export type ModelRunRecord = z.infer<typeof ModelRunRecordSchema>;

export const AuditLogEntrySchema = z.object({
  id: z.string(),
  actorId: z.string(),
  actorRole: UserRoleSchema,
  action: z.string(),
  entityType: z.enum(['incident', 'cluster', 'resource', 'evaluation', 'system']),
  entityId: z.string(),
  details: z.record(z.string(), z.unknown()),
  requestId: z.string().nullable(),
  createdAt: z.string(),
});
export type AuditLogEntry = z.infer<typeof AuditLogEntrySchema>;

export const IncidentClusterSchema = z.object({
  id: z.string(),
  title: z.string(),
  canonicalLocation: z.string().nullable(),
  coordinates: CoordinatesSchema.nullable(),
  hazardType: z.string(),
  severity: UrgencyLevelSchema,
  incidentIds: z.array(z.string()),
  reportCount: z.number().int().min(1),
  contradictions: z.array(z.string()).default([]),
  firstSeenAt: z.string(),
  lastSeenAt: z.string(),
  status: z.enum(['active', 'monitoring', 'resolved']).default('active'),
});
export type IncidentCluster = z.infer<typeof IncidentClusterSchema>;

export const OutboxEventSchema = z.object({
  id: z.string(),
  topic: z.string(),
  eventType: z.string(),
  payload: z.record(z.string(), z.unknown()),
  status: z.enum(['pending', 'processing', 'completed', 'failed', 'dlq']),
  attempts: z.number().int().min(0),
  maxAttempts: z.number().int().min(1),
  nextAttemptAt: z.string(),
  lastError: z.string().nullable(),
  createdAt: z.string(),
  updatedAt: z.string(),
});
export type OutboxEvent = z.infer<typeof OutboxEventSchema>;

export const DlqEventSchema = z.object({
  id: z.string(),
  outboxEventId: z.string(),
  topic: z.string(),
  eventType: z.string(),
  payload: z.record(z.string(), z.unknown()),
  attempts: z.number().int().min(0),
  errorReason: z.string(),
  failedAt: z.string(),
});
export type DlqEvent = z.infer<typeof DlqEventSchema>;

export const EvaluationComparisonEntrySchema = z.object({
  id: z.string(),
  modelId: z.string(),
  promptVersion: z.string(),
  mode: z.enum(['deterministic', 'live']),
  totalCases: z.number().int().min(0),
  urgencyAccuracy: z.number().min(0).max(1),
  criticalHighF1: z.number().min(0).max(1),
  hallucinationRate: z.number().min(0).max(1),
  locationPresenceAccuracy: z.number().min(0).max(1),
  unsupportedClaimRate: z.number().min(0).max(1).optional(),
  duplicatePrecision: z.number().min(0).max(1).optional(),
  duplicateRecall: z.number().min(0).max(1).optional(),
  p50LatencyMs: z.number().min(0).optional(),
  p95LatencyMs: z.number().min(0).optional(),
  costPerReportUsd: z.number().min(0).optional(),
  failureRate: z.number().min(0).max(1).optional(),
  evaluatedAt: z.string(),
});
export type EvaluationComparisonEntry = z.infer<
  typeof EvaluationComparisonEntrySchema
>;

export const VerificationRecordSchema = z.object({
  id: z.string(),
  incidentId: z.string(),
  actorId: z.string(),
  actorRole: UserRoleSchema,
  action: VerifyActionTypeSchema,
  previousStatus: VerificationStatusSchema,
  nextStatus: VerificationStatusSchema,
  operatorNotes: z.string().nullable(),
  edits: z.record(z.string(), z.unknown()).nullable(),
  linkedIncidentIds: z.array(z.string()).default([]),
  escalationReason: z.string().nullable(),
  createdAt: z.string(),
});
export type VerificationRecord = z.infer<typeof VerificationRecordSchema>;

export const IncidentLinkSchema = z.object({
  id: z.string(),
  sourceIncidentId: z.string(),
  targetIncidentId: z.string(),
  linkType: z.enum(['operator_link', 'cluster_member', 'contradiction']),
  createdBy: z.string(),
  notes: z.string().nullable(),
  createdAt: z.string(),
});
export type IncidentLink = z.infer<typeof IncidentLinkSchema>;

export const ResourceRecommendationRecordSchema = z.object({
  id: z.string(),
  incidentId: z.string(),
  resourceId: z.string().nullable(),
  teamType: z.string(),
  resources: z.array(z.string()),
  priority: z.number().int().min(1),
  distanceKm: z.number().min(0).nullable(),
  rationale: z.string(),
  requiresOperatorApproval: z.literal(true),
  approvalStatus: z
    .enum(['pending_approval', 'approved', 'rejected'])
    .default('pending_approval'),
  createdAt: z.string(),
});
export type ResourceRecommendationRecord = z.infer<
  typeof ResourceRecommendationRecordSchema
>;

export const AuthActorSchema = z.object({
  id: z.string(),
  role: UserRoleSchema,
  displayName: z.string(),
  authMode: z.enum(['demo_open', 'legacy_bearer', 'user_token']),
});
export type AuthActor = z.infer<typeof AuthActorSchema>;
