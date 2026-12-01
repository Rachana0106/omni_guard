import "./Pagination.css";

function buildPageNumbers(currentPage, totalPages) {
  if (totalPages <= 7) {
    return Array.from({ length: totalPages }, (_, i) => i + 1);
  }
  const pages = [1];
  if (currentPage > 3) pages.push("...");
  const start = Math.max(2, currentPage - 1);
  const end = Math.min(totalPages - 1, currentPage + 1);
  for (let p = start; p <= end; p += 1) {
    pages.push(p);
  }
  if (currentPage < totalPages - 2) pages.push("...");
  pages.push(totalPages);
  return pages;
}

function Pagination({
  page = 1,
  pageSize = 10,
  total = 0,
  totalPages = 1,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [10, 20, 50],
  loading = false,
}) {
  const safeTotalPages = Math.max(1, totalPages || Math.ceil(total / pageSize) || 1);
  const safePage = Math.min(Math.max(1, page), safeTotalPages);
  const startIdx = total === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const endIdx = total === 0 ? 0 : Math.min(safePage * pageSize, total);
  const pageItems = buildPageNumbers(safePage, safeTotalPages);

  return (
    <nav className="omni-pagination" aria-label="Pagination">
      <div className="omni-pagination-info">
        Showing <strong>{startIdx}&ndash;{endIdx}</strong> of <strong>{total}</strong> records
      </div>

      <div className="omni-pagination-controls">
        <button
          type="button"
          className="omni-page-btn"
          disabled={loading || safePage <= 1}
          onClick={() => onPageChange(safePage - 1)}
        >
          Previous
        </button>

        <div className="omni-page-numbers">
          {pageItems.map((item, idx) =>
            item === "..." ? (
              <span key={`ellipsis-${idx}`} className="omni-page-ellipsis">
                &hellip;
              </span>
            ) : (
              <button
                key={item}
                type="button"
                className={`omni-page-num ${item === safePage ? "active" : ""}`}
                disabled={loading || item === safePage}
                onClick={() => onPageChange(item)}
                aria-current={item === safePage ? "page" : undefined}
              >
                {item}
              </button>
            ),
          )}
        </div>

        <button
          type="button"
          className="omni-page-btn"
          disabled={loading || safePage >= safeTotalPages}
          onClick={() => onPageChange(safePage + 1)}
        >
          Next
        </button>
      </div>

      {onPageSizeChange && (
        <label className="omni-page-size">
          <span>Per page</span>
          <select
            value={pageSize}
            disabled={loading}
            onChange={(e) => onPageSizeChange(Number(e.target.value))}
          >
            {pageSizeOptions.map((opt) => (
              <option key={opt} value={opt}>
                {opt}
              </option>
            ))}
          </select>
        </label>
      )}
    </nav>
  );
}

export default Pagination;
