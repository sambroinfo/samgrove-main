/**
 * Deployment health endpoint. Intentionally independent of database imports so
 * Vercel can report application availability while database provisioning is pending.
 */
export default function handler(_req: any, res: any) {
  const databaseConfigured = Boolean(
    process.env.DATABASE_RUNTIME_URL &&
    process.env.DATABASE_SSL_CA_CERT
  );

  res.setHeader('Cache-Control', 'no-store');
  res.status(200).json({
    service: 'samgrove-api',
    brand: 'SAMGROVE',
    parent: 'SR Tech & Communication',
    status: databaseConfigured ? 'degraded' : 'not_configured',
    databaseConfigured,
    note: databaseConfigured
      ? 'Database settings are present; connectivity and migrations must still be verified.'
      : 'API runtime is deployed, but dedicated Supabase runtime credentials and CA certificate are not provisioned.',
  });
}
