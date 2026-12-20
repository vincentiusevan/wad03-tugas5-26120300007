export function getJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.trim().length < 16) {
    throw new Error(
      'Environment variable JWT_SECRET wajib disetel (minimal 16 karakter) dan tidak boleh ditulis di kode.'
    );
  }
  return secret;
}

export function getJwtExpiresIn() {
  return process.env.JWT_EXPIRES_IN || '15m';
}
