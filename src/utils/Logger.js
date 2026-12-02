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
      const fn = this.externalLogger.debug || this.externalLogger.info || this.externalLogger.log;
      if (typeof fn === "function") fn.call(this.externalLogger, message, ...args);
    }
  }
}

export const defaultLogger = new Logger();
