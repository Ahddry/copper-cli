"""Public referentials used to label findings."""

# https://top10.owasp.org/2025
OWASP_TOP10_2025 = {
    "A01:2025": "Broken Access Control",
    "A02:2025": "Security Misconfiguration",
    "A03:2025": "Software Supply Chain Failures",
    "A04:2025": "Cryptographic Failures",
    "A05:2025": "Injection",
    "A06:2025": "Insecure Design",
    "A07:2025": "Authentication Failures",
    "A08:2025": "Software or Data Integrity Failures",
    "A09:2025": "Security Logging and Alerting Failures",
    "A10:2025": "Mishandling of Exceptional Conditions",
}

# CWEs mapped to each 2025 category, from the "List of Mapped CWEs" of its page on
# https://top10.owasp.org/2025 (OWASP Foundation, CC BY-SA 4.0).
_MAPPED_CWES_2025 = {
    "A01:2025": (
        22, 23, 36, 59, 61, 65, 200, 201, 219, 276, 281, 282, 283, 284, 285, 352, 359, 377, 379,
        402, 424, 425, 441, 497, 538, 540, 548, 552, 566, 601, 615, 639, 668, 732, 749, 862, 863,
        918, 922, 1275,
    ),
    "A02:2025": (
        5, 11, 13, 15, 16, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174,
    ),
    "A03:2025": (
        447, 1035, 1104, 1329, 1357, 1395,
    ),
    "A04:2025": (
        261, 296, 319, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 334, 335,
        336, 337, 338, 340, 342, 347, 523, 757, 759, 760, 780, 916, 1240, 1241,
    ),
    "A05:2025": (
        20, 74, 76, 77, 78, 79, 80, 83, 86, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 103, 104,
        112, 113, 114, 115, 116, 129, 159, 470, 493, 500, 564, 610, 643, 644, 917,
    ),
    "A06:2025": (
        73, 183, 256, 266, 269, 286, 311, 312, 313, 316, 362, 382, 419, 434, 436, 444, 451, 454,
        472, 501, 522, 525, 539, 598, 602, 628, 642, 646, 653, 656, 657, 676, 693, 799, 807, 841,
        1021, 1022, 1125,
    ),
    "A07:2025": (
        258, 259, 287, 288, 289, 290, 291, 293, 294, 295, 297, 298, 299, 300, 302, 303, 304, 305,
        306, 307, 308, 309, 346, 350, 384, 521, 613, 620, 640, 798, 940, 941, 1390, 1391, 1392,
        1393,
    ),
    "A08:2025": (
        345, 353, 426, 427, 494, 502, 506, 509, 565, 784, 829, 830, 915, 926,
    ),
    "A09:2025": (
        117, 221, 223, 532, 778,
    ),
    "A10:2025": (
        209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 460, 476, 478, 484,
        550, 636, 703, 754, 755, 756,
    ),
}  # fmt: skip

OWASP_2025_BY_CWE = {
    f"CWE-{number}": category
    for category, numbers in _MAPPED_CWES_2025.items()
    for number in numbers
}

# Closest 2025 category for an older one, used when no CWE allows a precise mapping.
OWASP_2025_BY_OLDER = {
    "A01:2021": "A01:2025",
    "A02:2021": "A04:2025",
    "A03:2021": "A05:2025",
    "A04:2021": "A06:2025",
    "A05:2021": "A02:2025",
    "A06:2021": "A03:2025",
    "A07:2021": "A07:2025",
    "A08:2021": "A08:2025",
    "A09:2021": "A09:2025",
    "A10:2021": "A01:2025",
    "A01:2017": "A05:2025",
    "A02:2017": "A07:2025",
    "A03:2017": "A04:2025",
    "A04:2017": "A02:2025",
    "A05:2017": "A01:2025",
    "A06:2017": "A02:2025",
    "A07:2017": "A05:2025",
    "A08:2017": "A08:2025",
    "A09:2017": "A03:2025",
    "A10:2017": "A09:2025",
}

OWASP_TOP10_2021 = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery (SSRF)",
}

OWASP_TOP10_2017 = {
    "A01:2017": "Injection",
    "A02:2017": "Broken Authentication",
    "A03:2017": "Sensitive Data Exposure",
    "A04:2017": "XML External Entities (XXE)",
    "A05:2017": "Broken Access Control",
    "A06:2017": "Security Misconfiguration",
    "A07:2017": "Cross-Site Scripting (XSS)",
    "A08:2017": "Insecure Deserialization",
    "A09:2017": "Using Components with Known Vulnerabilities",
    "A10:2017": "Insufficient Logging & Monitoring",
}

OWASP_NAMES = {**OWASP_TOP10_2025, **OWASP_TOP10_2021, **OWASP_TOP10_2017}

OWASP_LATEST_EDITION = "2025"
OWASP_EDITIONS = {
    "2025": OWASP_TOP10_2025,
    "2021": OWASP_TOP10_2021,
    "2017": OWASP_TOP10_2017,
}

CWE_TOP25_YEAR = 2026
# https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html
CWE_TOP25 = frozenset(
    f"CWE-{number}"
    for number in (
        79, 78, 89, 306, 284, 94, 22, 502, 416, 862, 20, 787, 918,
        287, 434, 122, 288, 269, 121, 125, 200, 863, 693, 77, 98,
    )
)  # fmt: skip
