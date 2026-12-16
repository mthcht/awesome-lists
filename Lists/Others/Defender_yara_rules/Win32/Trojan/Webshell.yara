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
        $x_10_1 = "/c (powershell" wide //weight: 10
        $x_10_2 = "[System.Web.Configuration.WebConfigurationManager]::GetSection(" wide //weight: 10
        $x_10_3 = "system.web/machineKey" wide //weight: 10
        $x_10_4 = "System.Reflection.BindingFlags" wide //weight: 10
        $x_10_5 = "ValidationKeyInternal" wide //weight: 10
        $x_10_6 = "DecryptionKeyInternal" wide //weight: 10
        $x_10_7 = "validationKey=" wide //weight: 10
        $x_10_8 = "decryptionKey=" wide //weight: 10
        $x_10_9 = ".CompatibilityMode" wide //weight: 10
        $x_10_10 = "NemesIISEND-9c1f>>%TEMP%\\o" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Webshell_2147984126_1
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
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {4e 00 61 00 6d 00 65 00 73 00 70 00 61 00 63 00 65 00 3d 00 [0-1] 53 00 79 00 73 00 74 00 65 00 6d 00 2e 00 44 00 69 00 61 00 67 00 6e 00 6f 00 73 00 74 00 69 00 63 00 73 00}  //weight: 10, accuracy: Low
        $x_10_2 = "Convert.FromBase64String(" wide //weight: 10
        $x_10_3 = "Encoding.UTF8.GetString(" wide //weight: 10
        $x_10_4 = "a.StartInfo.FileName=String.Concat" wide //weight: 10
        $x_10_5 = {61 00 2e 00 53 00 74 00 61 00 72 00 74 00 49 00 6e 00 66 00 6f 00 2e 00 41 00 72 00 67 00 75 00 6d 00 65 00 6e 00 74 00 73 00 3d 00 [0-1] 2f 00 63 00}  //weight: 10, accuracy: Low
        $x_10_6 = "a.StartInfo.UseShellExecute=false" wide //weight: 10
        $x_10_7 = "a.StartInfo.RedirectStandardOutput=true" wide //weight: 10
        $x_10_8 = "a.StartInfo.RedirectStandardError=true" wide //weight: 10
        $x_10_9 = "a.StandardOutput.ReadToEnd(" wide //weight: 10
        $x_10_10 = "+a.StandardError.ReadToEnd" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_Webshell_2147984126_2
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

