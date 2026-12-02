// src/utils/Logger.js

/**
 * Simple logger that can be overridden by the user.
 * Defaults to console.
 */
export class Logger {
  constructor(options = {}) {
    this.enabled = options.enabled !== false;
    this.debug = options.debug || false;
    this.externalLogger = options.logger || console;
    this.maxMetricsPerName = options.maxMetricsPerName || 100;
    this.maxMetricNames = options.maxMetricNames || 200;
    this.maxTimers = options.maxTimers || 200;
    this.timers = new Map();
    this.metrics = new Map();
  }

  info(message, ...args) {
    if (this.enabled && typeof this.externalLogger.info === "function") {
      this.externalLogger.info(message, ...args);
    }
  }

  error(message, ...args) {
    if (this.enabled && typeof this.externalLogger.error === "function") {
      this.externalLogger.error(message, ...args);
    }
  }

  warn(message, ...args) {
    if (this.enabled) {
      const fn = this.externalLogger.warn || this.externalLogger.info;
      if (typeof fn === "function") fn.call(this.externalLogger, message, ...args);
    }
  }

  trace(message, ...args) {
    if (this.enabled && this.debug) {
      const fn =
        this.externalLogger.debug || this.externalLogger.info || this.externalLogger.log;
      if (typeof fn === "function") fn.call(this.externalLogger, message, ...args);
    }
  }

  /**
   * Start a named timer for performance measurement
   * @param {string} label - Timer label
   */
  time(label) {
    if (!this.timers.has(label) && this.timers.size >= this.maxTimers) {
      const oldestKey = this.timers.keys().next().value;
      this.timers.delete(oldestKey);
    }
    this.timers.set(label, performance.now());
  }

  /**
   * End a named timer and record the duration
   * @param {string} label - Timer label
   * @returns {number} Duration in milliseconds
   */
  timeEnd(label) {
    if (!this.timers.has(label)) {
      this.warn(`Timer "${label}" was not started`);
      return 0;
    }
    const start = this.timers.get(label);
    const duration = performance.now() - start;
    this.timers.delete(label);
    this.metric(label, duration, "ms");
    return duration;
  }

  /**
   * Record a metric value
   * @param {string} name - Metric name
   * @param {number} value - Metric value
   * @param {string} unit - Unit of measurement (optional)
   */
  metric(name, value, unit = "") {
    if (!this.metrics.has(name)) {
      if (this.metrics.size >= this.maxMetricNames) {
        const oldestKey = this.metrics.keys().next().value;
        this.metrics.delete(oldestKey);
      }
      this.metrics.set(name, []);
    }
    const entries = this.metrics.get(name);
    entries.push({ value, unit, timestamp: Date.now() });
    if (entries.length > this.maxMetricsPerName) {
      entries.shift();
    }
  }

  /**
   * Get all metrics (defensive copy)
   * @returns {Map} Metrics map
   */
  getMetrics() {
    const copy = new Map();
    for (const [k, v] of this.metrics.entries()) {
      copy.set(
        k,
        v.map((entry) => ({ ...entry })),
      );
    }
    return copy;
  }

  /**
   * Get statistics for a specific metric
   * @param {string} name - Metric name
   * @returns {object} Statistics object with min, max, avg, count
   */
  getMetricStats(name) {
    if (!this.metrics.has(name)) {
      return null;
    }
    const values = this.metrics.get(name).map((m) => m.value);
    return {
      min: Math.min(...values),
      max: Math.max(...values),
      avg: values.reduce((a, b) => a + b, 0) / values.length,
      count: values.length,
    };
  }

  /**
   * Clear all metrics
   */
  clearMetrics() {
    this.metrics.clear();
  }
}

export const defaultLogger = new Logger();
