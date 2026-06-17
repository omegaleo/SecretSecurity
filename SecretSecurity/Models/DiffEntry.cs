using System;
using System.Collections.Generic;
using System.Text;

namespace SecretSecurity.Models
{
    public class DiffEntry
    {
        public string File { get; set; }
        public int Line { get; set; }
        public string Content { get; set; }
    }
}
