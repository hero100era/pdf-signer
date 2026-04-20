/**
 * Shared HTTP utility with timeout/abort handling.
 * Eliminates duplicated AbortController + setTimeout + clearTimeout patterns.
 */

/**
 * Fetch a URL with an automatic timeout via AbortController.
 * @param {string} url - URL to fetch
 * @param {Object} [fetchOptions] - Options passed to fetch()
 * @param {number} [timeout=15000] - Timeout in milliseconds
 * @returns {Promise<Response>} - Fetch Response object
 * @throws {Error} If the request times out or the response is not ok
 */
export async function fetchWithTimeout(url, fetchOptions = {}, timeout = 15000) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeout);

  try {
    const response = await fetch(url, {
      ...fetchOptions,
      signal: controller.signal,
    });

    clearTimeout(timeoutId);
    return response;
  } catch (error) {
    clearTimeout(timeoutId);
    throw error;
  }
}
