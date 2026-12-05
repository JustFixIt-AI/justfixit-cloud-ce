/**
 * Search module — client.search(query, options)
 */
import type { SearchResult, SearchOptions } from "./types.js";

export interface SearchMixin {
  search(query: string, options?: SearchOptions): Promise<SearchResult>;
}

export function createSearchMethod(
  request: (method: string, path: string, body?: unknown) => Promise<unknown>,
): SearchMixin["search"] {
  return async function search(
    query: string,
    options?: SearchOptions,
  ): Promise<SearchResult> {
    const params = new URLSearchParams({ q: query });
    if (options?.platform) params.set("platform", options.platform);
    if (options?.tier) params.set("tier", options.tier);
    if (options?.category) params.set("category", options.category);
    if (options?.min_score !== undefined) {
      params.set("min_score", String(options.min_score));
    }
    if (options?.limit !== undefined) params.set("limit", String(options.limit));
    if (options?.offset !== undefined) {
      params.set("offset", String(options.offset));
    }
    const result = await request("GET", `/api/v1/search?${params.toString()}`);
    return result as SearchResult;
  };
}
