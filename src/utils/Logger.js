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
        if (this.enabled) {
            this.externalLogger.log(message, ...args);
        }
    }

    error(message, ...args) {
        if (this.enabled) {
            this.externalLogger.error(message, ...args);
        }
    }

    warn(message, ...args) {
        if (this.enabled) {
            this.externalLogger.warn(message, ...args);
        }
    }

    trace(message, ...args) {
        if (this.enabled && this.debug) {
            this.externalLogger.debug(message, ...args);
        }
    }
}

export const defaultLogger = new Logger();
