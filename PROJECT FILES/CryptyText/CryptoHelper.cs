using System.Security.Cryptography;
using System.Text;

namespace CryptyText;

public static class CryptoHelper
{
    private static readonly byte[] Magic = { 0x43, 0x54, 0x58, 0x31 }; // "CTX1" marker
    private const int SaltSize = 16;
    private const int IvSize = 16;
    private const int KeySize = 32; // AES-256
    private const int Iterations = 100_000;

    public static string Encrypt(string plainText, string pin)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] key = DeriveKey(pin, salt);

        using var aes = Aes.Create();
        aes.Key = key;
        aes.GenerateIV();

        using var encryptor = aes.CreateEncryptor();
        byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
        byte[] cipherBytes = encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);

        byte[] output = new byte[Magic.Length + SaltSize + IvSize + cipherBytes.Length];
        int offset = 0;
        Buffer.BlockCopy(Magic, 0, output, offset, Magic.Length); offset += Magic.Length;
        Buffer.BlockCopy(salt, 0, output, offset, SaltSize); offset += SaltSize;
        Buffer.BlockCopy(aes.IV, 0, output, offset, IvSize); offset += IvSize;
        Buffer.BlockCopy(cipherBytes, 0, output, offset, cipherBytes.Length);

        return Convert.ToBase64String(output);
    }

    public static string Decrypt(string cipherTextBase64, string pin)
    {
        byte[] data = Convert.FromBase64String(cipherTextBase64.Trim());

        if (data.Length < Magic.Length + SaltSize + IvSize)
            throw new CryptographicException("Data too short to be valid ciphertext.");

        int offset = 0;
        byte[] magic = new byte[Magic.Length];
        Buffer.BlockCopy(data, offset, magic, 0, Magic.Length); offset += Magic.Length;

        if (!magic.AsSpan().SequenceEqual(Magic))
            throw new CryptographicException("Missing CryptyText marker.");

        byte[] salt = new byte[SaltSize];
        Buffer.BlockCopy(data, offset, salt, 0, SaltSize); offset += SaltSize;

        byte[] iv = new byte[IvSize];
        Buffer.BlockCopy(data, offset, iv, 0, IvSize); offset += IvSize;

        byte[] cipherBytes = new byte[data.Length - offset];
        Buffer.BlockCopy(data, offset, cipherBytes, 0, cipherBytes.Length);

        byte[] key = DeriveKey(pin, salt);

        using var aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;

        using var decryptor = aes.CreateDecryptor();
        byte[] plainBytes = decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);

        return Encoding.UTF8.GetString(plainBytes);
    }

    // Structural check only — independent of PIN. Used for "already encrypted/decrypted" popups.
    public static bool LooksLikeCryptyTextCipher(string text)
    {
        try
        {
            byte[] data = Convert.FromBase64String(text.Trim());
            if (data.Length < Magic.Length + SaltSize + IvSize)
                return false;

            for (int i = 0; i < Magic.Length; i++)
                if (data[i] != Magic[i]) return false;

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static byte[] DeriveKey(string pin, byte[] salt)
    {
        using var pbkdf2 = new Rfc2898DeriveBytes(pin, salt, Iterations, HashAlgorithmName.SHA256);
        return pbkdf2.GetBytes(KeySize);
    }
}