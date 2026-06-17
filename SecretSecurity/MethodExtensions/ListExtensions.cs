using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Text;

namespace SecretSecurity.MethodExtensions
{
    public static class ListExtensions
    {
        public static ReadOnlySpan<string> AsReadOnlySpan(this IEnumerable<string> strings)
        {
            return new ReadOnlySpan<string>(strings.ToArray());
        }
    }
}
