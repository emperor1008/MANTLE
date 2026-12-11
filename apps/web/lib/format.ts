export function formatLocalTimestamp(isoUtc: string | null | undefined): string {
  if (!isoUtc) {
    return '—';
  }
  const date = new Date(isoUtc);
  if (Number.isNaN(date.getTime())) {
    return isoUtc;
  }
  return new Intl.DateTimeFormat(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(date);
}

export function truncateDigest(digest: string | null | undefined, keep = 14): string {
  if (!digest) {
    return '—';
  }
  if (digest.length <= keep + 8) {
    return digest;
  }
  return `${digest.slice(0, keep)}...${digest.slice(-6)}`;
}

export function formatCategoryLabel(category: string): string {
  return category
    .split('_')
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(' ');
}
