using System;
using System.Collections.Generic;
using System.Text;

namespace SecretSecurity.Models
{
    public enum FindingType
    {
        ApiKey,
        Token,
        PrivateKey,
        ConnectionString,
        CloudCredential,
        SuspiciousBlob
    }

    public enum Severity
    {
        Info,
        Warning,
        High,
        Critical
    }

    public class SecretFinding
    {
        public string File { get; set; }
        public int Line { get; set; }
        public FindingType Type { get; set; }        // "API Key", "Connection String"
        public string ValuePreview { get; set; }        // partially masked
        public Severity Severity { get; set; }
    }
}
