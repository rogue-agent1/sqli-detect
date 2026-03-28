#!/usr/bin/env python3
"""SQL injection detector — zero-dep."""
import re

PATTERNS=[
    (r"'\s*(OR|AND)\s+\d+\s*=\s*\d+","tautology"),
    (r";\s*(DROP|DELETE|UPDATE|INSERT|ALTER)\s","piggyback"),
    (r"UNION\s+(ALL\s+)?SELECT","union-based"),
    (r"'\s*--","comment injection"),
    (r"'\s*#","comment injection"),
    (r"/\*.*?\*/","block comment"),
    (r"WAITFOR\s+DELAY|SLEEP\s*\(|BENCHMARK\s*\(","time-based blind"),
    (r"LOAD_FILE\s*\(|INTO\s+(OUT|DUMP)FILE","file access"),
    (r"0x[0-9a-fA-F]+","hex encoding"),
    (r"CHAR\s*\(\d+","char encoding"),
]

def detect_sqli(input_str):
    findings=[]
    for pattern,category in PATTERNS:
        if re.search(pattern,input_str,re.I):
            findings.append({"category":category,"pattern":pattern})
    return findings

def parameterize(query, params):
    """Show how to use parameterized queries."""
    safe_query=query
    for i,p in enumerate(params):
        safe_query=safe_query.replace(f"${i+1}",repr(p),1)
    return safe_query

if __name__=="__main__":
    tests=["admin' OR 1=1 --","'; DROP TABLE users; --","' UNION SELECT * FROM passwords",
           "1; WAITFOR DELAY '0:0:5'","normal_input","admin'/**/OR/**/1=1"]
    for t in tests:
        findings=detect_sqli(t)
        status="⚠️  SQLI" if findings else "✅ Clean"
        print(f"  {status}: {t}")
        for f in findings: print(f"    → {f['category']}")
    print("\nParameterized query example:")
    print(f"  {parameterize('SELECT * FROM users WHERE name=$1 AND age=$2',['admin',25])}")
