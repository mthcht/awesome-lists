rule Trojan_Win32_SuspWebShellz_AA_2147982229_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.AA!MTB"
        threat_id = "2147982229"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[Convert]::ToBase64String(" wide //weight: 1
        $x_1_2 = "[IO.File]::ReadAllBytes($" wide //weight: 1
        $x_1_3 = "[IO.File]::WriteAllText" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_AB_2147982230_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.AB!MTB"
        threat_id = "2147982230"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[convert]::tobase64string([io.file]::readallbytes(" wide //weight: 1
        $x_1_2 = ".xml" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_AC_2147983393_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.AC!MTB"
        threat_id = "2147983393"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "certutil" wide //weight: 1
        $x_1_2 = "-decode" wide //weight: 1
        $x_1_3 = ".b64" wide //weight: 1
        $x_1_4 = ".aspx" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_D_2147984072_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.D!MTB"
        threat_id = "2147984072"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "31"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {5c 00 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 10, accuracy: High
        $x_10_2 = " /c" wide //weight: 10
        $x_10_3 = "& echo NEMESIIS" wide //weight: 10
        $x_1_4 = "powershell" wide //weight: 1
        $x_1_5 = "whoami" wide //weight: 1
        $x_1_6 = "hostname" wide //weight: 1
        $x_1_7 = "curl" wide //weight: 1
        $x_1_8 = "ipconfig" wide //weight: 1
        $x_1_9 = "certutil" wide //weight: 1
        $x_1_10 = "systeminfo" wide //weight: 1
        $x_1_11 = "sqlcmd" wide //weight: 1
        $x_1_12 = "schtasks" wide //weight: 1
        $x_1_13 = "wscript" wide //weight: 1
        $x_1_14 = "findstr" wide //weight: 1
        $x_1_15 = "tasklist" wide //weight: 1
        $x_1_16 = "sc query" wide //weight: 1
        $x_1_17 = "wmic " wide //weight: 1
        $x_1_18 = "net " wide //weight: 1
        $x_1_19 = "type " wide //weight: 1
        $x_1_20 = "ping " wide //weight: 1
        $x_1_21 = "cacls " wide //weight: 1
        $x_1_22 = "reg " wide //weight: 1
        $x_1_23 = "del " wide //weight: 1
        $x_1_24 = "ren " wide //weight: 1
        $x_1_25 = "dir " wide //weight: 1
        $x_1_26 = "for " wide //weight: 1
        $x_1_27 = "C:\\inetpub\\wwwroot" wide //weight: 1
        $x_1_28 = " 2> %TEMP%\\" wide //weight: 1
        $x_1_29 = " 2> C:\\" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 21 of ($x_1_*))) or
            ((2 of ($x_10_*) and 11 of ($x_1_*))) or
            ((3 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_SuspWebShellz_CCB_2147984139_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCB!MTB"
        threat_id = "2147984139"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "echo " wide //weight: 1
        $x_1_2 = ".b64" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_CCB_2147984139_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCB!MTB"
        threat_id = "2147984139"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "certutil -decode" wide //weight: 1
        $x_1_2 = ".b64" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_BBA_2147984572_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.BBA!MTB"
        threat_id = "2147984572"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "xp_cmdshell" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_BBD_2147984573_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.BBD!MTB"
        threat_id = "2147984573"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "foreach($" wide //weight: 1
        $x_1_2 = "Password=$($" wide //weight: 1
        $x_1_3 = ".SqlConnection($" wide //weight: 1
        $x_1_4 = ");while($" wide //weight: 1
        $x_1_5 = ".CreateCommand" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_BBE_2147984574_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.BBE!MTB"
        threat_id = "2147984574"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "& powershell" wide //weight: 1
        $x_1_2 = "echo" wide //weight: 1
        $x_1_3 = "where sqlcmd" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_BBF_2147984575_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.BBF!MTB"
        threat_id = "2147984575"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[IO.File]::ReadAllText" wide //weight: 1
        $x_1_2 = "FromBase64String($" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_BBG_2147984576_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.BBG!MTB"
        threat_id = "2147984576"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {64 00 69 00 72 00 20 00 5c 00 5c 00 [0-6] 2e 00 [0-6] 2e 00 [0-6] 2e 00 [0-6] 5c 00}  //weight: 1, accuracy: Low
        $x_10_2 = "\\ADMIN$\\" wide //weight: 10
        $x_10_3 = "\\N$\\" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_1_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_SuspWebShellz_BBBF_2147984577_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.BBBF!MTB"
        threat_id = "2147984577"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "cmd /c" wide //weight: 1
        $x_1_2 = "req query" wide //weight: 1
        $x_1_3 = "\\ExchangeServer" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_CCA_2147984578_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCA!MTB"
        threat_id = "2147984578"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "echo|set" wide //weight: 1
        $x_1_2 = ".aspx.b64" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_CCD_2147984579_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCD!MTB"
        threat_id = "2147984579"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[Convert]::ToBase64String([IO.File]::ReadAllBytes" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_CCE_2147984580_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCE!MTB"
        threat_id = "2147984580"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "DllImport(\"advapi32.dll" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_CCH_2147984581_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCH!MTB"
        threat_id = "2147984581"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "& rundll32" wide //weight: 1
        $x_1_2 = "ping -n" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_CCI_2147984582_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCI!MTB"
        threat_id = "2147984582"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "& powershell" wide //weight: 1
        $x_1_2 = "ping -n" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_CCJ_2147984583_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCJ!MTB"
        threat_id = "2147984583"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "[IO.File]::WriteAllBytes(" wide //weight: 1
        $x_1_2 = "Convert]::FromBase64String(" wide //weight: 1
        $x_1_3 = "); powershell" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_CCL_2147984584_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCL!MTB"
        threat_id = "2147984584"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "schtasks" wide //weight: 1
        $x_1_2 = "/create" wide //weight: 1
        $x_1_3 = "cmd.exe /c" wide //weight: 1
        $x_1_4 = "/ru SYSTEM" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_CCM_2147984585_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCM!MTB"
        threat_id = "2147984585"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Authentication Kerberos" wide //weight: 1
        $x_1_2 = ":FromBase64String" wide //weight: 1
        $x_1_3 = ":Unicode.GetString(" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win32_SuspWebShellz_E_2147984595_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.E"
        threat_id = "2147984595"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {5c 00 63 00 65 00 72 00 74 00 75 00 74 00 69 00 6c 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 5, accuracy: High
        $x_2_2 = {20 00 2d 00 66 00 20 00 [0-8] 68 00 74 00 74 00 70 00 [0-2] 3a 00 2f 00 2f 00}  //weight: 2, accuracy: Low
        $x_1_3 = " -urlcache" wide //weight: 1
        $x_1_4 = " -split" wide //weight: 1
        $x_1_5 = {43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 [0-32] 2e 00 62 00 61 00 74 00}  //weight: 1, accuracy: Low
        $x_1_6 = {43 00 3a 00 5c 00 57 00 69 00 6e 00 64 00 6f 00 77 00 73 00 5c 00 54 00 65 00 6d 00 70 00 5c 00 [0-32] 2e 00 65 00 78 00 65 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_2_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win32_SuspWebShellz_CCCC_2147984981_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShellz.CCCC!MTB"
        threat_id = "2147984981"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShellz"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "echo" wide //weight: 1
        $x_1_2 = ".b64" wide //weight: 1
        $x_1_3 = "cmd.exe" wide //weight: 1
        $x_1_4 = " /c" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

