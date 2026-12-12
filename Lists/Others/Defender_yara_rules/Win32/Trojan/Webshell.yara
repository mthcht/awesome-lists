rule Trojan_Win32_Webshell_2147984126_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/Webshell!atmn"
        threat_id = "2147984126"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "Webshell"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "k9Q29udmVydC5Gcm9tQmFzZTY0U3RyaW5n" wide //weight: 10
        $x_10_2 = "jPUVuY29kaW5nLlVURjguR2V0U3RyaW5n" wide //weight: 10
        $x_10_3 = "EuU3RhcnRJbmZvLkZpbGVOYW1lPVN0cmluZy5Db25jYX" wide //weight: 10
        $x_10_4 = "hLlN0YXJ0SW5mby5Vc2VTaGVsbEV4ZWN1dGU9ZmFsc2" wide //weight: 10
        $x_10_5 = "YS5TdGFydEluZm8uUmVkaXJlY3RTdGFuZGFyZE91dHB1dD10cnVl" wide //weight: 10
        $x_10_6 = "EuU3RhcnRJbmZvLlJlZGlyZWN0U3RhbmRhcmRFcnJvcj10cnVl" wide //weight: 10
        $x_10_7 = "hLlN0YW5kYXJkT3V0cHV0LlJlYWRUb0VuZC" wide //weight: 10
        $x_10_8 = "K2EuU3RhbmRhcmRFcnJvci5SZWFkVG9Fbm" wide //weight: 10
        $x_10_9 = "-decode %TEMP%\\s.b64" wide //weight: 10
        $x_10_10 = {43 00 3a 00 5c 00 69 00 6e 00 65 00 74 00 70 00 75 00 62 00 5c 00 77 00 77 00 77 00 72 00 6f 00 6f 00 74 00 5c 00 90 00 02 00 0e 00 2e 00 61 00 73 00 70 00 78 00}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

