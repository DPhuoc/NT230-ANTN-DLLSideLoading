using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SideloadDetect.Detection;

public static class AuthenticodeVerifier
{
    public static SignatureInfo GetSignature(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return new SignatureInfo(IsSigned: null, IsTrusted: null, Publisher: null, Status: "NoPath");

        if (!File.Exists(path))
            return new SignatureInfo(IsSigned: null, IsTrusted: null, Publisher: null, Status: "NotFound");

        try
        {
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
            var publisher = string.IsNullOrWhiteSpace(certificate.Subject) ? null : certificate.Subject;

            try
            {
                using var chain = new X509Chain();
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
                chain.ChainPolicy.DisableCertificateDownloads = true;

                var trusted = chain.Build(certificate);
                if (trusted)
                    return new SignatureInfo(IsSigned: true, IsTrusted: true, Publisher: publisher, Status: "ChainTrusted");

                var statuses = chain.ChainStatus
                    .Select(s => s.Status)
                    .Where(s => s != X509ChainStatusFlags.NoError)
                    .Distinct()
                    .ToArray();

                var statusText = statuses.Length == 0
                    ? "ChainUntrusted"
                    : $"ChainUntrusted:{string.Join(",", statuses)}";

                return new SignatureInfo(IsSigned: true, IsTrusted: false, Publisher: publisher, Status: statusText);
            }
            catch (Exception ex)
            {
                return new SignatureInfo(IsSigned: true, IsTrusted: null, Publisher: publisher, Status: $"ChainError:{ex.GetType().Name}");
            }
        }
        catch (CryptographicException)
        {
            return new SignatureInfo(IsSigned: false, IsTrusted: false, Publisher: null, Status: "Unsigned");
        }
        catch (Exception ex)
        {
            return new SignatureInfo(IsSigned: null, IsTrusted: null, Publisher: null, Status: $"SignatureCheckError:{ex.GetType().Name}");
        }
    }
}
