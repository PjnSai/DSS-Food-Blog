// Pagination helpers. Lists are read one page at a time (LIMIT/OFFSET with bound
// parameters) instead of loading everything, and the page number is clamped so a request
// such as ?page=99999999 cannot force the database to skip millions of rows.
export const MAX_PAGE = 500;

export function readPage(value) {
  const page = Number.parseInt(typeof value === "string" ? value : "", 10);
  if (!Number.isInteger(page) || page < 1) return 1;
  return Math.min(page, MAX_PAGE);
}

export function pageWindow(page, perPage) {
  return { limit: perPage, offset: (page - 1) * perPage };
}

// Builds the links for the page-links partial. `basePath` is a fixed route and `params`
// holds the other query values to keep (such as the search term); URLSearchParams encodes
// them, so user input cannot break out of the link.
export function buildPagination({ page, perPage, total, basePath, params = {}, pageParam = "page", hash = "" }) {
  const totalPages = Math.max(1, Math.min(MAX_PAGE, Math.ceil(total / perPage)));
  const current = Math.min(page, totalPages);
  const href = (n) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value !== undefined && value !== null && value !== "") query.set(key, String(value));
    }
    if (n > 1) query.set(pageParam, String(n));
    const qs = query.toString();
    return `${basePath}${qs ? `?${qs}` : ""}${hash}`;
  };
  return {
    page: current,
    totalPages,
    prevHref: current > 1 ? href(current - 1) : null,
    nextHref: current < totalPages ? href(current + 1) : null
  };
}
