/**
 * Deployment health endpoint, independent of database modules.
 */
export default function handler(req, res) {
  const databaseConfigured = Boolean(
    process.env.DATABASE_RUNTIME_URL && process.env.DATABASE_SSL_CA_CERT
  );
  res.setHeader('Cache-Control', 'no-store');
  res.status(200).json({
    service: 'samgrove-api',
    brand: 'SAMGROVE',
    parent: 'SR Tech & Communication',
    status: databaseConfigured ? 'degraded' : 'not_configured',
    databaseConfigured,
    note: databaseConfigured
      ? 'Database settings are present; connectivity and migrations still require verification.'
      : 'The API function is deployed, but dedicated Supabase runtime credentials and CA certificate are not provisioned.',
  });
}
