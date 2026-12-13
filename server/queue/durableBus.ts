import type { OutboxEvent } from '../../shared/index.js';
import type {
  CrisisRepository,
  OutboxEnqueueInput,
  QueueDepthSnapshot,
} from '../db/schema.js';
import {
  KafkaEventBusAdapter,
  type EventBusAdapter,
} from './kafkaAdapter.js';

export type OutboxConsumerHandler = (event: OutboxEvent) => Promise<void>;

export const OUTBOX_TOPICS = {
  TEXT_TRIAGE: 'triage.text',
  VISION_ANALYSIS: 'triage.vision',
  SPEECH_TRANSCRIPTION: 'triage.speech',
  VIDEO_FRAMES: 'triage.video',
  RAG_INDEX: 'rag.index',
  CLUSTER_SYNC: 'cluster.sync',
  INCIDENT_EVENTS: 'incident.events',
} as const;

export class QueueBackpressureError extends Error {
  readonly statusCode = 503;
  readonly retryAfterSec: number;
  readonly queueDepth: QueueDepthSnapshot;

  constructor(queueDepth: QueueDepthSnapshot, maxQueueDepth: number) {
    super(
      `Queue backpressure active: ${queueDepth.totalActive} pending/processing events (limit ${maxQueueDepth})`,
    );
    this.name = 'QueueBackpressureError';
    this.retryAfterSec = Math.min(30, Math.max(2, Math.ceil(queueDepth.totalActive / 100)));
    this.queueDepth = queueDepth;
  }
}

export interface DurableBusOptions {
  maxQueueDepth?: number;
  maxAttempts?: number;
  baseRetryDelayMs?: number;
  workerConcurrency?: number;
  pollIntervalMs?: number;
  kafkaAdapter?: EventBusAdapter;
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function computeExponentialBackoffMs(
  attempts: number,
  baseDelayMs: number,
): number {
  if (baseDelayMs <= 0) return 0;
  const exp = baseDelayMs * 2 ** Math.max(0, attempts - 1);
  const jitter = Math.floor(Math.random() * Math.max(10, Math.round(exp * 0.25)));
  return Math.min(60_000, exp + jitter);
}

/**
 * Local transactional-outbox durable event bus backed by `CrisisRepository`
 * (`outbox_events` + `dlq_events`), with bounded concurrency, exponential
 * backoff retries, DLQ isolation, backpressure (`MAX_QUEUE_DEPTH`), and
 * optional Kafka adapter fallback.
 */
export class InProcessDurableBus {
  private readonly repo: CrisisRepository;
  private readonly maxQueueDepth: number;
  private readonly defaultMaxAttempts: number;
  private readonly baseRetryDelayMs: number;
  private readonly workerConcurrency: number;
  private readonly pollIntervalMs: number;
  private readonly kafkaAdapter: EventBusAdapter;
  private readonly consumers = new Map<string, OutboxConsumerHandler>();
  private timer: ReturnType<typeof setInterval> | null = null;
  private draining = false;

  constructor(repo: CrisisRepository, options: DurableBusOptions = {}) {
    this.repo = repo;
    this.maxQueueDepth =
      options.maxQueueDepth ??
      parsePositiveInt(process.env.MAX_QUEUE_DEPTH, 500);
    this.defaultMaxAttempts = options.maxAttempts ?? 3;
    this.baseRetryDelayMs =
      options.baseRetryDelayMs ??
      (process.env.NODE_ENV === 'test' ? 0 : 250);
    this.workerConcurrency = options.workerConcurrency ?? 4;
    this.pollIntervalMs = options.pollIntervalMs ?? 500;
    this.kafkaAdapter = options.kafkaAdapter ?? new KafkaEventBusAdapter();
  }

  registerConsumer(topic: string, handler: OutboxConsumerHandler): void {
    this.consumers.set(topic, handler);
  }

  registerMultimodalWorkers(workers: {
    TextWorker?: OutboxConsumerHandler;
    VisionWorker?: OutboxConsumerHandler;
    SpeechWorker?: OutboxConsumerHandler;
    VideoFrameWorker?: OutboxConsumerHandler;
  }): void {
    if (workers.TextWorker) {
      this.registerConsumer(OUTBOX_TOPICS.TEXT_TRIAGE, workers.TextWorker);
    }
    if (workers.VisionWorker) {
      this.registerConsumer(OUTBOX_TOPICS.VISION_ANALYSIS, workers.VisionWorker);
    }
    if (workers.SpeechWorker) {
      this.registerConsumer(
        OUTBOX_TOPICS.SPEECH_TRANSCRIPTION,
        workers.SpeechWorker,
      );
    }
    if (workers.VideoFrameWorker) {
      this.registerConsumer(
        OUTBOX_TOPICS.VIDEO_FRAMES,
        workers.VideoFrameWorker,
      );
    }
  }

  checkBackpressure(): QueueDepthSnapshot {
    const depth = this.repo.getQueueDepth();
    if (depth.totalActive >= this.maxQueueDepth) {
      throw new QueueBackpressureError(depth, this.maxQueueDepth);
    }
    return depth;
  }

  enqueue(input: OutboxEnqueueInput): {
    event: OutboxEvent;
    queueDepth: QueueDepthSnapshot;
  } {
    this.checkBackpressure();
    const event = this.repo.enqueueOutboxEvent({
      ...input,
      maxAttempts: input.maxAttempts ?? this.defaultMaxAttempts,
    });
    const queueDepth = this.repo.getQueueDepth();
    return { event, queueDepth };
  }

  async drainOnce(nowIso = new Date().toISOString()): Promise<{
    claimed: number;
    acked: number;
    retried: number;
    dlqMoved: number;
  }> {
    if (this.draining) {
      return { claimed: 0, acked: 0, retried: 0, dlqMoved: 0 };
    }
    this.draining = true;
    try {
      const events = this.repo.claimOutboxEvents(this.workerConcurrency, nowIso);
      if (events.length === 0) {
        return { claimed: 0, acked: 0, retried: 0, dlqMoved: 0 };
      }

      let acked = 0;
      let retried = 0;
      let dlqMoved = 0;

      await Promise.all(
        events.map(async (event) => {
          try {
            const handler = this.consumers.get(event.topic);
            if (handler) {
              await handler(event);
            }
            if (this.kafkaAdapter.configured) {
              const kafkaRes = await this.kafkaAdapter.publish(event);
              if (!kafkaRes.delivered && !handler) {
                throw new Error(
                  kafkaRes.error ?? 'Kafka delivery failed; retained for retry',
                );
              }
            }
            this.repo.ackOutboxEvent(event.id);
            acked += 1;
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            const delayMs = computeExponentialBackoffMs(
              event.attempts,
              this.baseRetryDelayMs,
            );
            const nextAttemptAt = new Date(Date.now() + delayMs).toISOString();
            const outcome = this.repo.retryOrDlqOutboxEvent(
              event.id,
              msg,
              nextAttemptAt,
            );
            if (outcome.movedToDlq) {
              dlqMoved += 1;
            } else {
              retried += 1;
            }
          }
        }),
      );

      return { claimed: events.length, acked, retried, dlqMoved };
    } finally {
      this.draining = false;
    }
  }

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.drainOnce();
    }, this.pollIntervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  getMetrics() {
    const queueDepth = this.repo.getQueueDepth();
    return {
      maxQueueDepth: this.maxQueueDepth,
      backpressureActive: queueDepth.totalActive >= this.maxQueueDepth,
      queueDepth,
      registeredTopics: Array.from(this.consumers.keys()),
      kafka: this.kafkaAdapter.getStatus(),
    };
  }
}
