import net from 'node:net';
import type { OutboxEvent } from '../../shared/index.js';

export interface KafkaPublishResult {
  delivered: boolean;
  transport: 'kafka' | 'sqlite_outbox_fallback';
  error?: string;
}

export interface KafkaTransportClient {
  publish(topic: string, event: OutboxEvent): Promise<void>;
}

export interface EventBusAdapter {
  readonly name: string;
  readonly configured: boolean;
  isAvailable(): boolean;
  publish(event: OutboxEvent): Promise<KafkaPublishResult>;
  getStatus(): {
    adapter: string;
    configured: boolean;
    available: boolean;
    brokers: string[];
    lastError: string | null;
  };
}

export interface KafkaAdapterOptions {
  brokers?: string[];
  client?: KafkaTransportClient;
  connectTimeoutMs?: number;
}

function parseBrokers(raw: string | undefined): string[] {
  if (!raw?.trim()) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function probeTcpBroker(
  broker: string,
  timeoutMs: number,
): Promise<boolean> {
  return new Promise((resolve) => {
    const [host, portRaw] = broker.split(':');
    const port = Number.parseInt(portRaw ?? '9092', 10);
    if (!host || !Number.isFinite(port) || port <= 0) {
      resolve(false);
      return;
    }
    const socket = net.createConnection({ host, port });
    let settled = false;
    const finish = (ok: boolean): void => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
  });
}

/**
 * Optional Kafka adapter activated only when `KAFKA_BROKERS` is set.
 * When Kafka is unconfigured or unreachable, cleanly reports fallback to
 * the local SQLite transactional outbox so accepted reports are never lost.
 */
export class KafkaEventBusAdapter implements EventBusAdapter {
  readonly name = 'kafka';
  readonly brokers: string[];
  readonly configured: boolean;
  private readonly client?: KafkaTransportClient;
  private readonly connectTimeoutMs: number;
  private available = false;
  private lastError: string | null = null;

  constructor(options: KafkaAdapterOptions = {}) {
    this.brokers =
      options.brokers ?? parseBrokers(process.env.KAFKA_BROKERS);
    this.configured = this.brokers.length > 0;
    this.client = options.client;
    this.connectTimeoutMs = options.connectTimeoutMs ?? 500;
    this.available = Boolean(this.configured && this.client);
  }

  isAvailable(): boolean {
    return this.configured && this.available;
  }

  async publish(event: OutboxEvent): Promise<KafkaPublishResult> {
    if (!this.configured) {
      return {
        delivered: false,
        transport: 'sqlite_outbox_fallback',
        error: 'KAFKA_BROKERS not configured',
      };
    }

    if (this.client) {
      try {
        await this.client.publish(event.topic, event);
        this.available = true;
        this.lastError = null;
        return { delivered: true, transport: 'kafka' };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        this.available = false;
        this.lastError = msg;
        return {
          delivered: false,
          transport: 'sqlite_outbox_fallback',
          error: msg,
        };
      }
    }

    // No external Kafka client library installed: probe TCP reachability honestly.
    const reachable = await probeTcpBroker(
      this.brokers[0]!,
      this.connectTimeoutMs,
    );
    if (!reachable) {
      const msg = `Kafka broker unreachable (${this.brokers[0]}); falling back to SQLite outbox`;
      this.available = false;
      this.lastError = msg;
      return {
        delivered: false,
        transport: 'sqlite_outbox_fallback',
        error: msg,
      };
    }

    const msg =
      'Kafka wire protocol client not attached; retained in SQLite outbox';
    this.available = false;
    this.lastError = msg;
    return {
      delivered: false,
      transport: 'sqlite_outbox_fallback',
      error: msg,
    };
  }

  getStatus() {
    return {
      adapter: this.name,
      configured: this.configured,
      available: this.available,
      brokers: [...this.brokers],
      lastError: this.lastError,
    };
  }
}
