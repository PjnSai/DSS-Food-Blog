// Pagination helpers: pages are read with LIMIT/OFFSET and the page number is capped, so
// ?page=99999999 cannot make the database skip millions of rows.
export const MAX_PAGE = 500;

export function readPage(value) {
  const page = Number.parseInt(typeof value === "string" ? value : "", 10);
  if (!Number.isInteger(page) || page < 1) return 1;
  return Math.min(page, MAX_PAGE);
}

export function pageWindow(page, perPage) {
  return { limit: perPage, offset: (page - 1) * perPage };
}

// Builds links for the pagination partial. URLSearchParams encodes the values.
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
