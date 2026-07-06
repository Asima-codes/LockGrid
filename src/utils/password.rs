use bcrypt::{hash, verify, DEFAULT_COST};

/// Hash a plaintext password using bcrypt.
/// Returns the hashed password string.
pub fn hash_password(password: &str) -> Result<String, bcrypt::BcryptError> {
    hash(password, DEFAULT_COST)
}

/// Verify a plaintext password against a bcrypt hash.
/// Returns true if the password matches the hash.
pub fn verify_password(password: &str, hash: &str) -> Result<bool, bcrypt::BcryptError> {
    verify(password, hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_hashing_and_verification() {
        let password = "my_secret_password_123";
        let hashed = hash_password(password).expect("Failed to hash password");

        // Hash should be different from original
        assert_ne!(hashed, password);

        // Verification should succeed
        assert!(verify_password(password, &hashed).unwrap());

        // Wrong password should fail
        assert!(!verify_password("wrong_password", &hashed).unwrap());
    }
}
