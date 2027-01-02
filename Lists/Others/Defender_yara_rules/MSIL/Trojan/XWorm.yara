rule Trojan_MSIL_XWorm_GCD_2147838082_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GCD!MTB"
        threat_id = "2147838082"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {fe 09 05 00 20 26 35 b2 04 26 26 fe 09 04 00 20 35 6a 07 00 26 26 73 04 00 00 0a fe 0e 00 00 fe 09 00 00 6f ?? ?? ?? 0a fe 0e 01 00 20 00 00 00 00 fe 0e 02 00 2b 2f fe 0c 01 00 fe 0c 02 00 93 fe 0e 03 00 fe 0c 00 00 fe 0c 03 00 fe 09 02 00 59 d1}  //weight: 10, accuracy: Low
        $x_1_2 = "Invoke" ascii //weight: 1
        $x_1_3 = "set_UseShellExecute" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_C_2147842659_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.C!MTB"
        threat_id = "2147842659"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {6f 1b 00 00 0a 00 06 72 ?? ?? ?? ?? 28 18 00 00 0a 0b 07 11 04 28 1c 00 00 0a 00}  //weight: 10, accuracy: Low
        $x_1_2 = "sys_run.bat" wide //weight: 1
        $x_1_3 = "antivirus isn't blocking the script execution" wide //weight: 1
        $x_1_4 = "cipherText" ascii //weight: 1
        $x_1_5 = "password" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_CXR_2147843453_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.CXR!MTB"
        threat_id = "2147843453"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {1b 2d 24 26 28 ?? ?? ?? ?? 06 6f ?? ?? ?? ?? 28 ?? ?? ?? ?? 17 2d 13 26 07 16 07 8e 69 18 2d 0d 26 26 26 07 0c de 10 0a 2b da 0b 2b eb 28 ?? ?? ?? ?? 2b}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AX_2147846424_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AX!MTB"
        threat_id = "2147846424"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {73 25 00 00 0a 13 05 11 05 07 6f ?? ?? ?? 0a 17 73 27 00 00 0a 13 06 00 02 28 ?? ?? ?? 0a 0c 11 06 08 16 08 8e 69 6f ?? ?? ?? 0a 00 11 06}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_CXRL_2147847845_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.CXRL!MTB"
        threat_id = "2147847845"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {72 01 01 00 70 6f ?? 00 00 0a 6f ?? 00 00 0a [0-5] 06 18 6f ?? 00 00 0a 06 6f ?? 00 00 0a 13 04 02 0d 11 04 09 16 09 8e b7 6f ?? 00 00 0a 0b de 11 de 0f 25 28 ?? 00 00 0a 13 05 28 ?? 00 00 0a de 00 07}  //weight: 1, accuracy: Low
        $x_1_2 = "5xaDLhNA4xr7Tocwz" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MC_2147850596_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MC!MTB"
        threat_id = "2147850596"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "XWorm V3.1" wide //weight: 1
        $x_1_2 = "\\root\\SecurityCenter2" wide //weight: 1
        $x_1_3 = "Select * from AntivirusProduct" wide //weight: 1
        $x_1_4 = "PCLogoff" wide //weight: 1
        $x_1_5 = "shutdown.exe /f /s /t 0" wide //weight: 1
        $x_1_6 = "Urlhide" wide //weight: 1
        $x_1_7 = "StopDDos" wide //weight: 1
        $x_1_8 = "RunRecovery" wide //weight: 1
        $x_1_9 = "-ExecutionPolicy Bypass -File" wide //weight: 1
        $x_1_10 = "[ENTER]" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_CXLM_2147850803_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.CXLM!MTB"
        threat_id = "2147850803"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "RunAntiAnalysis" ascii //weight: 1
        $x_1_2 = "GetAntivirus" ascii //weight: 1
        $x_1_3 = "CheckDefender" ascii //weight: 1
        $x_1_4 = "CrowdStrike" ascii //weight: 1
        $x_1_5 = "encryptDirectory" ascii //weight: 1
        $x_1_6 = "EncryptPassword" ascii //weight: 1
        $x_1_7 = "SandBox" ascii //weight: 1
        $x_1_8 = "VirtualBox" ascii //weight: 1
        $x_1_9 = "DDebugger" ascii //weight: 1
        $x_1_10 = "AntiCis" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RDC_2147851346_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RDC!MTB"
        threat_id = "2147851346"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {7e 0e 00 00 04 6f 7b 00 00 0a 02 16 02 8e 69 6f 7c 00 00 0a 0a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RDD_2147851624_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RDD!MTB"
        threat_id = "2147851624"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {28 1e 00 00 06 80 01 00 00 04 7e 01 00 00 04 28 03 00 00 06 28 1c 00 00 0a 28 1d 00 00 0a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RDE_2147851754_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RDE!MTB"
        threat_id = "2147851754"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {28 11 00 00 0a 0a 06 28 04 00 00 06 28 12 00 00 0a 0a 06 72 3f 00 00 70 28 12 00 00 0a 0a 06}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_NWM_2147853096_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.NWM!MTB"
        threat_id = "2147853096"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 28 2f 00 00 06 28 ?? 00 00 06 0b 07 8e 69 28 ?? 00 00 0a 72 ?? 00 00 70 28 ?? 00 00 0a 28 ?? 00 00 06 0c 06 08 16 08 8e 69 6f ?? 00 00 0a}  //weight: 5, accuracy: Low
        $x_5_2 = {6f 62 00 00 0a 6f ?? 00 00 0a 00 07 18 6f ?? 00 00 0a 00 07 6f ?? 00 00 0a 0d 02 13 04 09 11 04 16 11 04 8e 69 6f ?? 00 00 0a}  //weight: 5, accuracy: Low
        $x_1_3 = "Plugin.Resources" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_NW_2147891165_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.NW!MTB"
        threat_id = "2147891165"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {28 f1 00 00 0a 02 6f ?? ?? 00 0a 0a 06 0b 1f 20 8d ?? ?? 00 01 25 d0 ?? ?? 00 04 28 ?? ?? 00 0a 0c 28 ?? ?? 00 0a 03 6f ?? ?? 00 0a 28 ?? ?? 00 06 0d 73 ?? ?? 00 0a 13 04 28 ?? ?? 00 06 13 05 11 05 08 6f ?? ?? 00 0a 11 05 09 6f ?? ?? 00 0a 11 04 11 05 6f ?? ?? 00 0a 17 73 ?? ?? 00 0a 13 06 11 06 07 16 07 8e 69 6f ?? ?? 00 0a 11 06 6f ?? ?? 00 0a 11 04 6f ?? ?? 00 0a 28 ?? ?? 00 0a}  //weight: 5, accuracy: Low
        $x_1_2 = "WriteProcessMemory" ascii //weight: 1
        $x_1_3 = "hotqft.Resources" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_NW_2147891165_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.NW!MTB"
        threat_id = "2147891165"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "OfflineKeylogger Not Enabled" wide //weight: 2
        $x_2_2 = "StopDDos" wide //weight: 2
        $x_2_3 = "shutdown.exe /f /s /t 0" wide //weight: 2
        $x_2_4 = "ExecutionPolicy Bypass -File" wide //weight: 2
        $x_1_5 = "injRun" wide //weight: 1
        $x_1_6 = "Modified successfully!" wide //weight: 1
        $x_1_7 = "Select * from AntivirusProduct" wide //weight: 1
        $x_1_8 = "Plugins Removed!" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MBJS_2147892681_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MBJS!MTB"
        threat_id = "2147892681"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "$38c4f9b5-a084-4c14-bebe-a7690f8d4b1e" ascii //weight: 10
        $x_10_2 = "$038ce683-2255-442c-8674-62e8cfe85954" ascii //weight: 10
        $x_1_3 = "XClient.exe" ascii //weight: 1
        $x_1_4 = "FromBase64String" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 2 of ($x_1_*))) or
            ((2 of ($x_10_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_XWorm_CCDT_2147895861_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.CCDT!MTB"
        threat_id = "2147895861"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ekovnI.tnioPyrtnE.daoL" wide //weight: 1
        $x_1_2 = "4D5A90000300000004000000FFFF0000B80000000000000040" wide //weight: 1
        $x_1_3 = "001113729F0A007016286A00000A1633207E260000046FA500000ADE0F25282400000A1304282600000ADE00386A040000111372B10A007016" wide //weight: 1
        $x_1_4 = "6F00494E44415445005370726561640055414300416E746976" wide //weight: 1
        $x_1_5 = "79436F6D70616E7941747472696275746500417373656D626C" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AMBA_2147902297_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AMBA!MTB"
        threat_id = "2147902297"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {d2 05 53 00 71 00 51 00 c7 05 44 00 4d 00 41 00 c7 05 44 00 41 00 45 00 c7 05 44 00 41 00 41 00 a9 05 2a 00 38 00 41 00 c7 05 49 00 67 00 41 00 c7 05 44 00 41 00 41 00 c7 05 44 00 41 00 41 00 d7}  //weight: 2, accuracy: High
        $x_2_2 = {d2 05 48 00 30 00 68 00 d0 05 42 00 68 00 70 00 e5 05 7c 00 42 00 77 00 e5 05 68 00 39 00 6e 00}  //weight: 2, accuracy: High
        $x_1_3 = "SelenaGomez.Program" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AMBB_2147902298_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AMBB!MTB"
        threat_id = "2147902298"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {06 07 02 17 8d ?? 00 00 01 0c 08 16 07 8c ?? 00 00 01 a2 08 14 28}  //weight: 2, accuracy: Low
        $x_2_2 = {16 17 9c 11 ?? 28 ?? 00 00 0a 28 ?? 00 00 0a 14 72 ?? ?? 00 70 16 8d ?? ?? ?? ?? 14 14 14 28 ?? 00 00 0a 28 ?? 00 00 0a 14 72 ?? ?? 00 70 18 8d ?? ?? ?? ?? 0d 09 16 14 a2 09 17 14 a2 09 14 14 14 17}  //weight: 2, accuracy: Low
        $x_1_3 = "XorObject" ascii //weight: 1
        $x_1_4 = "EntryPoint" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_KAC_2147902680_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.KAC!MTB"
        threat_id = "2147902680"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {28 03 00 00 2b 0b 2b 00 07 2a}  //weight: 1, accuracy: High
        $x_1_2 = {34 00 35 00 34 00 37 00 39 00 37 00 30 00 36 00 35 00 30 00 30 00 35 00 30 00 37 00 32 00 36}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_CCHT_2147903438_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.CCHT!MTB"
        threat_id = "2147903438"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {06 08 7e 45 00 00 04 28 ?? 00 00 06 6f ?? 01 00 0a 6f ?? 01 00 0a 06 18 6f ?? 01 00 0a 06 6f ?? 01 00 0a 13 04 02 0d 11 04 09 16 09 8e b7 6f ?? 01 00 0a 0b de 11}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_B_2147904800_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.B!MTB"
        threat_id = "2147904800"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {11 04 73 8a 00 00 0a 6f 8b 00 00 0a 19 33 18 07 11 04 6f 62 00 00 0a 72 01 04 00 70 28 33 00 00 0a}  //weight: 10, accuracy: High
        $x_5_2 = "\\WizWorm\\" ascii //weight: 5
        $x_3_3 = "Select * from AntivirusProduct" wide //weight: 3
        $x_2_4 = "SELECT * FROM FirewallProduct" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_B_2147904800_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.B!MTB"
        threat_id = "2147904800"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "\\Plugins\\Stealer" ascii //weight: 1
        $x_1_2 = "XWorm" ascii //weight: 1
        $x_1_3 = "Stealer.dll" wide //weight: 1
        $x_1_4 = "sitemanager.xml" wide //weight: 1
        $x_1_5 = "recentservers.xml" wide //weight: 1
        $x_1_6 = "os_crypt" wide //weight: 1
        $x_1_7 = "\\discord\\Local State" wide //weight: 1
        $x_1_8 = "\\Telegram Desktop\\tdata" wide //weight: 1
        $x_1_9 = "\\Google\\Chrome\\User Data" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RDF_2147904897_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RDF!MTB"
        threat_id = "2147904897"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8e 69 6f 45 00 00 0a 0a 06 0b}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RDG_2147906099_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RDG!MTB"
        threat_id = "2147906099"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {11 04 09 16 09 8e b7 6f ef 00 00 0a 0b}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GPB_2147906996_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GPB!MTB"
        threat_id = "2147906996"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0c 08 17 61 d1 0c 07 08 6f ?? 00 00 0a 26 09 17 58 0d 09 02}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GPB_2147906996_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GPB!MTB"
        threat_id = "2147906996"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "MasonRAT" ascii //weight: 2
        $x_1_2 = "appdatas" ascii //weight: 1
        $x_1_3 = "RegWrite" ascii //weight: 1
        $x_1_4 = "MasonKit" ascii //weight: 1
        $x_1_5 = "DDosT" ascii //weight: 1
        $x_1_6 = "Cilpper" ascii //weight: 1
        $x_1_7 = "injRun" ascii //weight: 1
        $x_1_8 = "taskkill" ascii //weight: 1
        $x_1_9 = "create /f /sc minute" ascii //weight: 1
        $x_1_10 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((7 of ($x_1_*))) or
            ((1 of ($x_2_*) and 5 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_XWorm_AXW_2147908235_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXW!MTB"
        threat_id = "2147908235"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {11 04 11 0b 11 0a 11 0b 6f ?? 00 00 0a 5d 6f ?? 00 00 0a 6f ?? 00 00 0a 26 11 04 09 11 0a 6f ?? 00 00 0a 16 6f ?? 00 00 0a 6f ?? 00 00 0a 26 00 11 0a 17 58 13 0a 11 0a 09 6f}  //weight: 3, accuracy: Low
        $x_2_2 = "phantom.ext" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXW_2147908235_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXW!MTB"
        threat_id = "2147908235"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0a 16 0b 2b 2d 06 07 9a 0c 72 ?? 00 00 70 08 6f ?? 00 00 0a 08 6f ?? 00 00 0a 8c ?? 00 00 01 28 ?? 00 00 0a 28 ?? 00 00 0a de 03 26 de 00 07 17 58}  //weight: 2, accuracy: Low
        $x_1_2 = "a1044216.xsph.ru/" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXW_2147908235_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXW!MTB"
        threat_id = "2147908235"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "a88d60ed-a77a-4724-8158-78f38e7fb298" ascii //weight: 1
        $x_2_2 = "ImmobiliWinForms.FormTipoImmobile.resources" ascii //weight: 2
        $x_2_3 = "ImmobiliWinForms.NuovoImmobile.resources" ascii //weight: 2
        $x_1_4 = "SELECT * FROM Proprietari" wide //weight: 1
        $x_1_5 = "SELECT * FROM TipiImmobile" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RDI_2147911515_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RDI!MTB"
        threat_id = "2147911515"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0d 07 16 09 a2 07 17 08 6f 3c 00 00 0a a2 07 18 07 16 9a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SPZF_2147912608_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SPZF!MTB"
        threat_id = "2147912608"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 07 08 6f ?? ?? ?? 0a 0d 12 03 28 ?? ?? ?? 0a 1f 64 fe 01 13 04 11 04 2c 0e 00 06 6f ?? ?? ?? 0a 13 05 38 dd 00 00 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SG_2147914272_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SG!MTB"
        threat_id = "2147914272"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Urlhide" wide //weight: 1
        $x_1_2 = "shutdown.exe -L" wide //weight: 1
        $x_1_3 = "RunShell" wide //weight: 1
        $x_1_4 = "OfflineKeylogger Not Enabled" wide //weight: 1
        $x_1_5 = "/dev/disk/by-uuid" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AMAI_2147914740_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AMAI!MTB"
        threat_id = "2147914740"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {1f 16 5d 91 13 ?? 07 09 91 11 ?? 61 13 ?? 07 09 17 58 08 5d 91}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AMAJ_2147914863_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AMAJ!MTB"
        threat_id = "2147914863"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {04 0a 06 72 ?? 00 00 70 6f ?? 00 00 0a 28 ?? 00 00 06 0b 07 06 72 ?? 01 00 70 6f ?? 00 00 0a 28 ?? 00 00 06 0c 02 28 ?? 00 00 06 0d 08 09 8e 69 1f 40 12 04 28 ?? 00 00 06 26 09 16 08 09 8e 69 28 ?? 00 00 0a 00 08 09 8e 69 11 04 12 05 28 ?? 00 00 06 26 00}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SPXF_2147915068_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SPXF!MTB"
        threat_id = "2147915068"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {2b 23 2b 28 2b 2d 09 08 6f ?? ?? ?? 0a 08 6f ?? ?? ?? 0a 0a de 0a}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SPCF_2147915069_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SPCF!MTB"
        threat_id = "2147915069"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0a 06 06 6f ?? ?? ?? 0a 06 6f ?? ?? ?? 0a 6f ?? ?? ?? 0a 0b 73 08 00 00 0a 0c 08 07 17 73 09 00 00 0a 0d 28 ?? ?? ?? 06 13 04 09 11 04 16 11 04 8e 69}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RDJ_2147915123_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RDJ!MTB"
        threat_id = "2147915123"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {09 6f 35 01 00 0a 13 07 73 36 01 00 0a 13 04 11 04 11 07 17}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RDK_2147916220_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RDK!MTB"
        threat_id = "2147916220"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {11 0a 91 11 09 61 13 0b 11 07 17 58 08 58 08 5d 13 0c}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AMAA_2147918470_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AMAA!MTB"
        threat_id = "2147918470"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {08 5d 08 58 13 [0-30] 08 5d 13 [0-20] 61 [0-50] 20 00 04 00 00 59 [0-40] 20 00 01 00 00 5d 13}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AYA_2147919075_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AYA!MTB"
        threat_id = "2147919075"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "RunBotKiller" ascii //weight: 2
        $x_2_2 = "DetectVirtualMachine" ascii //weight: 2
        $x_2_3 = "DetectDebugger" ascii //weight: 2
        $x_2_4 = "DetectSandboxie" ascii //weight: 2
        $x_1_5 = "CreateMutex" ascii //weight: 1
        $x_1_6 = "payload" ascii //weight: 1
        $x_1_7 = "Select * from Win32_ComputerSystem" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RDL_2147919879_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RDL!MTB"
        threat_id = "2147919879"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {08 17 73 29 00 00 0a 13 04 11 04 06 16 06 8e 69 6f 2a 00 00 0a 09 6f 2b 00 00 0a 13 05}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AMMI_2147920213_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AMMI!MTB"
        threat_id = "2147920213"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0b 09 08 07 28 ?? 00 00 0a 28 ?? 00 00 0a 28 ?? 00 00 0a 0a 28 ?? 00 00 0a 06 6f ?? 00 00 0a 6f ?? 00 00 0a 14 14 6f ?? 00 00 0a 74 ?? 00 00 01 13}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_DG_2147923702_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.DG!MTB"
        threat_id = "2147923702"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {11 04 11 13 95 d2 13 14 09 11 12 07 11 12 91 11 14 61 d2}  //weight: 3, accuracy: High
        $x_1_2 = {00 11 04 11 0c 11 0c 9e 00 11 0c 17 58 13 0c}  //weight: 1, accuracy: High
        $x_1_3 = "E4ZDFA4U8X5579G4VFS95G" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MBXV_2147923885_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MBXV!MTB"
        threat_id = "2147923885"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {20 a0 00 00 00 91 61 20 94 00 00 00 5f 9c}  //weight: 2, accuracy: High
        $x_1_2 = "Ac3yJZ5DcWkhZZ15W4" ascii //weight: 1
        $x_1_3 = "01fbf31b53a1" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RDM_2147923892_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RDM!MTB"
        threat_id = "2147923892"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {08 28 02 00 00 06 6f 20 00 00 0a 13 04 12 04 28 21 00 00 0a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXO_2147924204_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXO!MTB"
        threat_id = "2147924204"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {16 13 0a 2b 2b 11 05 11 0a 8f 15 00 00 01 25 47 08 d2 61 d2 52 11 0a 20 ff 00 00 00 5f 2d 0b 08 08 5a 20 b7 5c 8a 00 6a 5e 0c 11 0a 17 58 13 0a 11 0a 11 05 8e 69 32 cd}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXO_2147924204_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXO!MTB"
        threat_id = "2147924204"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0a 16 13 04 02 28 ?? 00 00 0a 0c 08 13 08 16 13 07 2b 3a 11 08 11 07 91 13 06 11 06 09 11 04 6f ?? 00 00 0a 28 ?? 00 00 0a 61 b4 28 ?? 00 00 0a 13 05 06 11 05 6f ?? 00 00 0a 11 04 17 d6 09 6f}  //weight: 3, accuracy: Low
        $x_2_2 = {61 b4 13 05 06 11 05 6f ?? 00 00 0a 09 17 d6 08 6f ?? 00 00 0a 5d 0d 11 06 17 d6 13 06 11 06 11 08 32 bf}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXM_2147924636_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXM!MTB"
        threat_id = "2147924636"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0a 16 0b 2b 39 06 07 9a 0c 1f 0a 28 ?? 00 00 0a 72 ?? 00 00 70 08 6f ?? 00 00 0a 08 6f ?? 00 00 0a 8c ?? 00 00 01 28 ?? 00 00 0a 28 ?? 00 00 0a 28 ?? 00 00 0a de 03 26 de 00 07 17 58}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXM_2147924636_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXM!MTB"
        threat_id = "2147924636"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {07 07 19 62 58 0b 07 07 1f 0b 64 61 0b 07 07 1f 0f 62 58 0b 07 1f 18 64 20 ff 00 00 00 5f 0c 07 1f 10 64 20 ff 00 00 00 5f 0d 07 1e 64 20 ff 00 00 00 5f 13 04 07 20 ff 00 00 00 5f 13 05 08 76 6c 09 76 6c}  //weight: 5, accuracy: High
        $x_3_2 = {59 0b 03 7b ?? 00 00 04 2c 48 03 7b ?? 00 00 04 12 00 28 ?? 00 00 0a 6f ?? 00 00 0a 07 17 59 25 0b 16 30 01}  //weight: 3, accuracy: Low
        $x_2_3 = "GetPixel" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_PXM_2147926249_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.PXM!MTB"
        threat_id = "2147926249"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {16 72 85 00 00 70 a2 25 17 08 a2 25 18 72 6a 01 00 70 a2}  //weight: 2, accuracy: High
        $x_2_2 = "$2310f750-46f3-4540-933b-8e52ec7a5068" ascii //weight: 2
        $x_1_3 = "AddFolderToDefenderExclusionList" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_PXM_2147926249_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.PXM!MTB"
        threat_id = "2147926249"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = "Hastane_Proje" wide //weight: 4
        $x_3_2 = {00 04 28 42 00 00 06 26 7e 0d 00 00 04 18 6f ?? 00 00 0a 00 02 03 02 03 02 02 03 05 28 ?? 00 00 06 0a 2b 00 06 2a}  //weight: 3, accuracy: Low
        $x_2_3 = {00 02 02 72 97 00 00 70 16 28 ?? 00 00 06 0a 2b 00 06 2a}  //weight: 2, accuracy: Low
        $x_1_4 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_PDM_2147926251_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.PDM!MTB"
        threat_id = "2147926251"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {00 03 04 05 73 99 01 00 0a 0b 07 1f 18 6f ?? ?? ?? 0a 0c 07 1e 6f ?? ?? ?? 0a 0d 00 73 9b 01 00 0a 13 04 11 04 08 6f ?? ?? ?? 0a 00 11 04 09 6f ?? ?? ?? 0a 00 11 04 17 6f ?? ?? ?? 0a 00 11 04 18 6f ?? ?? ?? 0a 00 11 04 6f ?? ?? ?? 0a 13 05 11 05 02 16 02 8e 69 6f ?? ?? ?? 0a 13 06 11 06 0a de 20}  //weight: 3, accuracy: Low
        $x_2_2 = "resources/bidoslxufit" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ACEA_2147926724_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ACEA!MTB"
        threat_id = "2147926724"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0a 0b 07 72 15 00 00 70 28 ?? 00 00 0a 6f ?? 00 00 0a 07 72 47 00 00 70 28 ?? 00 00 0a 6f ?? 00 00 0a 07 6f ?? 00 00 0a 06 16 06 8e 69 6f ?? 00 00 0a 0c dd 10 00 00 00 07 39 06 00 00 00 07 6f ?? 00 00 0a dc}  //weight: 3, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AZEA_2147927534_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AZEA!MTB"
        threat_id = "2147927534"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {2b 69 38 6e 00 00 00 2b 31 72 ?? 05 00 70 2b 2d 2b 32 2b 37 72 ?? 06 00 70 2b 33 2b 38 2b 3d 6f ?? 00 00 0a 28 ?? ?? 00 06 0b 07 16 07 8e 69 6f ?? 00 00 0a 0c 1e 2c cf de 2f 06 2b cc 28 ?? 00 00 0a 2b cc 6f ?? 00 00 0a 2b c7 06 2b c6 28 ?? 00 00 0a 2b c6 6f ?? 00 00 0a 2b c1 06 2b c0}  //weight: 3, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AEFA_2147927663_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AEFA!MTB"
        threat_id = "2147927663"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0a 0a 06 17 6f ?? 00 00 0a 06 18 6f ?? 00 00 0a 73 0f 00 00 0a 25 06 03 04 6f ?? 00 00 0a 17 73 11 00 00 0a 25 02 16 02 8e 69 6f ?? 00 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 0b de 09}  //weight: 4, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_PLKH_2147929214_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.PLKH!MTB"
        threat_id = "2147929214"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0a 0d 09 06 07 6f ?? 00 00 0a 13 04 73 ?? 00 00 0a 13 05 11 05 11 04 17 73 ?? 00 00 0a 13 06 11 06 08 16 08 8e 69 6f ?? 00 00 0a 11 05 6f ?? 00 00 0a 13 07 de 27 11 06 2c 07 11 06 6f ?? 00 00 0a dc}  //weight: 10, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BA_2147930133_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BA!MTB"
        threat_id = "2147930133"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {11 08 11 07 91 13 06 11 06 09 11 04 6f 27 00 00 0a 28 28 00 00 0a 61 b4 28 29 00 00 0a 13 05 06 11 05 6f 2a 00 00 0a 11 04 17 d6 09 6f 2b 00 00 0a 5d 13 04 11 07 17 d6 13 07 11 07 11 08 8e b7 32 be}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BA_2147930133_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BA!MTB"
        threat_id = "2147930133"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {06 07 8f 07 00 00 01 25 71 07 00 00 [0-6] 61 d2 81 07 00 00 01 06 07 8f 07 00 00 01 25 71 07 00 00 01 07 1f 7f 5f d2 61 d2 81 07 00 00 01 07 17 58 0b 07 06 8e 69 32}  //weight: 2, accuracy: Low
        $x_1_2 = "Invoke" ascii //weight: 1
        $x_1_3 = "FromBase64String" ascii //weight: 1
        $x_1_4 = "GetCommandLineArgs" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SAN_2147931431_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SAN!MTB"
        threat_id = "2147931431"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {73 17 00 00 0a 25 02 6f 18 00 00 0a 25 17 6f 19 00 00 0a 25 17 6f 1a 00 00 0a 28 1b 00 00 0a 26 72 01 00 00 70 28 1c 00 00 0a de 18}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_PLIVH_2147932349_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.PLIVH!MTB"
        threat_id = "2147932349"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {07 11 04 02 11 04 17 62 6f ?? 00 00 0a 28 ?? 00 00 06 1a 62 02 11 04 17 62 17 58 6f ?? 00 00 0a 28 ?? 00 00 06 58 d2 9c 11 04 17 58 13 04 11 04 06 17 63 32 cb}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AAB_2147933381_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AAB!MTB"
        threat_id = "2147933381"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0a 06 18 6f ?? 00 00 0a 02 28 ?? 00 00 0a 0d 06 6f ?? 00 00 0a 13 04 11 04 09 16 09 8e 69 6f ?? 00 00 0a 13 05 28 ?? 00 00 0a 11 05 6f ?? 00 00 0a 13 06 dd}  //weight: 4, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AWX_2147933736_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AWX!MTB"
        threat_id = "2147933736"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0b 06 8e 69 8d 16 00 00 01 0c 16 0d 2b 13 08 09 06 09 91 07 09 07 8e 69 5d 91 61 d2 9c 09 17 58 0d 09 06 8e 69 32 e7}  //weight: 2, accuracy: High
        $x_1_2 = "ResVolk.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AWX_2147933736_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AWX!MTB"
        threat_id = "2147933736"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0b 16 0c 2b 3a 06 08 9a 28 ?? 00 00 0a 03 08 03 6f ?? 00 00 0a 5d 6f ?? 00 00 0a 0d 09 59 08 1f 0a 5d 59 20 00 01 00 00 58 20 00 01 00 00 5d d1 13 04 07 11 04 6f ?? 00 00 0a 26 08 17 58 0c 08 06 8e 69}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BB_2147934263_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BB!MTB"
        threat_id = "2147934263"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {02 6f 1c 00 00 0a 0a 06 18 5b 8d 76 00 00 01 0b 16 0c 2b 18 07 08 18 5b 02 08 18 6f 90 00 00 0a 1f 10 28 96 00 00 0a 9c 08 18 58 0c 08 06 32 e4}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAA_2147934274_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAA!MTB"
        threat_id = "2147934274"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {9c 08 11 04 d6 0c 11 04 1f 1f 63 08 61 11 04 1f 1f 63 09 61 31 9e}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ARX_2147934292_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ARX!MTB"
        threat_id = "2147934292"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0b 16 0c 2b 3a 06 08 9a 28 ?? 00 00 0a 03 08 03 6f ?? 00 00 0a 5d 6f ?? 00 00 0a 0d 09 59 08 1f 2b 5d 59 20 00 01 00 00 58 20 00 01 00 00 5d d1 13 04 07 11 04 6f ?? 00 00 0a 26 08 17 58 0c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ARX_2147934292_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ARX!MTB"
        threat_id = "2147934292"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0a 16 0b 2b 1b 06 07 18 58 5a 06 07 17 58 1f 1f 5f 63 61 0a 06 20 87 d6 12 00 5d 0a 07 17 58 0b 07 1d}  //weight: 3, accuracy: High
        $x_2_2 = {11 05 11 06 9a 0b 07 6f ?? 00 00 0a 6f ?? 00 00 0a 0c 08 72 31 00 00 70 6f ?? 00 00 0a 3a 92 00 00 00 08 72 3f 00 00 70 6f}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ARM_2147934594_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ARM!MTB"
        threat_id = "2147934594"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0b 16 0c 2b 3a 06 08 9a 28 ?? 00 00 0a 03 08 03 6f ?? 00 00 0a 5d 6f ?? 00 00 0a 0d 09 59 08 1f ?? 5d 59 20 00 01 00 00 58 20 00 01 00 00 5d d1 13 04 07 11 04 6f ?? 00 00 0a 26 08 17 58}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ARM_2147934594_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ARM!MTB"
        threat_id = "2147934594"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {09 1a 5a 11 08 1b 5a 58 1f 0a 5d 17 58 13 09 11 08 1f 0a 5d 17 58 13 0a 09 1f 0a 5d 17 58 13 0b 02 09 11 08 6f ?? 00 00 0a 13 0c 04 03 6f ?? 00 00 0a 59 13 0d 11 0c 11 0d 03}  //weight: 2, accuracy: Low
        $x_1_2 = "ChinhDo.Transactions" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_PHU_2147934712_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.PHU!MTB"
        threat_id = "2147934712"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {07 11 04 07 8e 69 5d 91 13 05 06 11 04 8f ?? 00 00 01 25 47 11 05 1d 5a 20 00 01 00 00 5d d2 61 d2 52 08 11 04 06 11 04 91 11 04 1f 0d 5a 20 00 01 00 00 5d 59 11 05 61 d2 9c 11 04 17 58 13 04 11 04 06 8e 69 32 b9}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_PTL_2147935315_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.PTL!MTB"
        threat_id = "2147935315"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {2b 13 08 09 06 09 91 07 09 07 8e 69 5d 91 61 d2 9c 09 17 58 0d 09 06 8e 69 32 e7 28 10 00 00 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_HHD_2147935321_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.HHD!MTB"
        threat_id = "2147935321"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0a 0b 07 20 ?? 63 00 00 28 ?? 02 00 06 28 ?? 00 00 0a 6f ?? 00 00 0a 07 20 ?? 63 00 00 28 ?? 02 00 06 28 ?? 00 00 0a 6f ?? 00 00 0a 07 6f ?? 00 00 0a 02 16 02 8e 69 6f ?? 00 00 0a 0c de 1b}  //weight: 10, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_HHI_2147935393_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.HHI!MTB"
        threat_id = "2147935393"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0a 07 1f 10 8d ?? 00 00 01 25 d0 ?? 01 00 04 28 ?? 00 00 0a 6f ?? 00 00 0a 06 07 6f ?? 00 00 0a 17 73 ?? 00 00 0a 25 02 16 02 8e 69 6f ?? 00 00 0a 6f ?? 00 00 0a 06 28 ?? 00 00 06 00 2a}  //weight: 10, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAB_2147935403_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAB!MTB"
        threat_id = "2147935403"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {00 06 07 02 07 91 03 07 03 6f ?? 00 00 0a 5d 6f ?? 00 00 0a 61 d2 9c 00 07 17 58 0b 07 02 8e 69 fe 04 0d 09 2d da}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAB_2147935403_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAB!MTB"
        threat_id = "2147935403"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {00 17 13 05 16 13 06 2b 21 00 07 11 04 11 06 58 91 08 11 06 91 fe 01 13 0e 11 0e 2d 06 00 16 13 05 2b 12 00 11 06 17 58 13 06 11 06 1a fe 04 13 0e 11 0e 2d d4}  //weight: 2, accuracy: High
        $x_1_2 = "CreateInstance" ascii //weight: 1
        $x_1_3 = "GetParameters" ascii //weight: 1
        $x_1_4 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_NIT_2147935436_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.NIT!MTB"
        threat_id = "2147935436"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {73 3b 00 00 0a 20 e8 03 00 00 20 88 13 00 00 6f 3c 00 00 0a 28 21 00 00 0a 7e 0f 00 00 04 2d 0a 28 1e 00 00 06 28 18 00 00 06 7e 16 00 00 04 6f 3d 00 00 0a 26 17 2d c8}  //weight: 2, accuracy: High
        $x_1_2 = "AES_Decryptor" ascii //weight: 1
        $x_1_3 = "Antivirus" ascii //weight: 1
        $x_1_4 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_NIT_2147935436_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.NIT!MTB"
        threat_id = "2147935436"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {73 35 00 00 0a 13 06 11 06 17 6f ?? 00 00 0a 11 06 1b 8d 35 00 00 01 13 0a 11 0a 16 72 ?? 01 00 70 a2 11 0a 17 7e 0f 00 00 04 28 37 00 00 0a a2 11 0a 18 72 ?? 01 00 70 a2 11 0a 19 07 a2 11 0a 1a 72 ?? 01 00 70 a2 11 0a 28 38 00 00 0a 6f ?? 00 00 0a 11 06 28 3a 00 00 0a 13 05 11 05 6f ?? 00 00 0a de 0f}  //weight: 2, accuracy: Low
        $x_2_2 = {0a de 00 72 ?? 01 00 70 28 ?? 00 00 0a 72 ?? 01 00 70 7e 0f 00 00 04 28 ?? 00 00 0a 28 ?? 00 00 0a 13 08 28 ?? 00 00 06 6f ?? 00 00 0a 6f ?? 00 00 0a 72 ?? 01 00 70 17 6f ?? 00 00 0a 7e 0f 00 00 04 28 ?? 00 00 0a 11 08 6f ?? 00 00 0a 7e 0f 00 00 04 11 08 28 ?? 00 00 0a de 0f}  //weight: 2, accuracy: Low
        $x_1_3 = "schtasks.exe" wide //weight: 1
        $x_1_4 = "AntivirusProduct" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_DB_2147935494_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.DB!MTB"
        threat_id = "2147935494"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {08 09 06 09 91 07 09 07 8e 69 5d 91 61 d2 9c 09 17 58 0d 09 06 8e 69 32 e7 28 12 00 00 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_DC_2147935495_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.DC!MTB"
        threat_id = "2147935495"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {5d d2 61 d2 52 08 11 04 06 11 04 91 11 04 1f 12 5a 20 00 01 00 00 5d 59 11 05 61 d2 9c 11 04 17 58 13 04 11 04 06 8e 69 32 b8}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SWA_2147935633_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SWA!MTB"
        threat_id = "2147935633"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {02 74 10 00 00 01 6f 6e 00 00 0a 6f 6f 00 00 0a 6f 6a 00 00 0a 72 22 03 00 70 72 a4 01 00 70 6f 70 00 00 0a 28 6d 00 00 0a 39 2a 00 00 00 02 74 10 00 00 01 6f 6e 00 00 0a 6f 6f 00 00 0a 6f 6a 00 00 0a 72 22 03 00 70 72 a4 01 00 70 6f 70 00 00 0a 0a dd 6f 00 00 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AWO_2147935662_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AWO!MTB"
        threat_id = "2147935662"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0b 07 16 28 ?? 00 00 0a 8c 55 00 00 01 a2 07 17 28 ?? 00 00 0a a2 07 18 28 ?? 00 00 0a a2 07 19 28 ?? 00 00 0a a2 07 1a 28}  //weight: 3, accuracy: Low
        $x_2_2 = {2c 28 08 06 07 28 ?? 00 00 0a 16 6f ?? 00 00 0a 13 07 12 07 28 ?? 00 00 0a 6f ?? 00 00 0a 07 11 06 12 01 28 ?? 00 00 0a 2d d8}  //weight: 2, accuracy: Low
        $x_1_3 = {13 04 16 0d 2b 56 11 04 09 9a 0a 06 6f ?? 00 00 0a 13 06 16 13 05 2b 38 11 06 11 05 9a 0c 08 6f ?? 00 00 0a 72 ?? 0e 00 70 03 28 ?? 00 00 0a 6f ?? 00 00 0a 2c 14 06 6f ?? 00 00 0a 08 6f ?? 00 00 0a 6f ?? 00 00 0a 0b 2b 1d 11 05 17 d6 13 05 11 05 11 06 8e b7 32 c0}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AWM_2147935693_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AWM!MTB"
        threat_id = "2147935693"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {0d 16 13 04 2b 21 06 09 8f 16 00 00 01 25 47 07 11 04 91 09 1b 5d 58 d2 61 d2 52 09 17 58 0d 11 04 17 58 08 5d 13 04 09 06 8e 69 32 d9}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AWM_2147935693_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AWM!MTB"
        threat_id = "2147935693"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {11 0a 11 06 28 ?? 00 00 0a 11 0a 20 80 00 00 00 28 ?? 00 00 0a 73 ?? 00 00 0a 13 0b 11 0b 11 0a 6f ?? 00 00 0a 11 0b 17 6f ?? 00 00 0a 11 0b 11 0a 28 ?? 00 00 0a 6f ?? 00 00 0a 11 0b 16 6f}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SPDA_2147935750_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SPDA!MTB"
        threat_id = "2147935750"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {5d 58 d2 61 d2 52 09 17 58 0d 11 04 17 58 08 5d 13 04 09 06 8e 69}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AUNA_2147935837_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AUNA!MTB"
        threat_id = "2147935837"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0a 06 02 6f ?? 00 00 0a 73 ?? 00 00 0a 0b 07 06 6f ?? 00 00 0a 17 73 ?? 00 00 0a 0c 2b 15 2b 16 16 2b 16 8e 69 2b 15 2b 1a 2b 1b 2b 20 2b 21 2b 26 de 4c 08 2b e8 03 2b e7 03 2b e7 6f ?? 00 00 0a 2b e4 08 2b e3 6f ?? 00 00 0a 2b de 07 2b dd 6f ?? 00 00 0a 2b d8 0d 2b d7}  //weight: 3, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAC_2147936290_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAC!MTB"
        threat_id = "2147936290"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {03 11 04 6f 4e 01 00 0a 04 11 04 6f 4e 01 00 0a fe 01 16 fe 01 13 05 11 05 2c 02 2b 1a 08 03 11 04 6f 4e 01 00 0a 6f af 02 00 0a 26 11 04 17 d6 13 04 11 04 09 31 c9}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BSA_2147936339_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BSA!MTB"
        threat_id = "2147936339"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "36"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "ZWM2MzJmZDktMTY5NC00ZjRhLTliZmYtZjIwNjAwZTM3OTgx" ascii //weight: 10
        $x_10_2 = "185.7.214.108/a.exe" ascii //weight: 10
        $x_10_3 = "LoadOP" ascii //weight: 10
        $x_6_4 = "aHR0cDovLzE4NS43LjIxNC4xMDgvYS5leGU" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AOX_2147936424_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AOX!MTB"
        threat_id = "2147936424"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {03 11 04 1c 58 28 ?? 00 00 0a 13 0e 16 13 11 2b 75 03 11 0d 1f 0c 58 28 ?? 00 00 0a 13 12 03 11 0d 1f 10 58 28 ?? 00 00 0a 13 13 03 11 0d 1f 14 58 28 ?? 00 00 0a 13 14 11 13 2c 3d 11 13}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SIG_2147936585_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SIG!MTB"
        threat_id = "2147936585"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {0b 06 07 28 14 00 00 0a 0c 08 72 51 89 01 70 72 5b 89 01 70 6f 15 00 00 0a 28 16 00 00 0a 0d 14 13 04 11 04 13 05 09 28 17 00 00 0a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AWR_2147936631_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AWR!MTB"
        threat_id = "2147936631"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {16 13 04 2b 41 11 05 11 04 9a 0d 07 09 6f ?? 00 00 0a 72 ?? 0b 00 70 28 ?? 00 00 0a 09 6f ?? 00 00 0a 13 06 12 06 28 ?? 00 00 0a 28 ?? 00 00 0a 72 ?? 0b 00 70 28 ?? 00 00 0a 28 ?? 00 00 0a 0b 11 04 17 d6}  //weight: 2, accuracy: Low
        $x_3_2 = {13 05 2b 2b 11 05 6f ?? 01 00 0a 0d 08 09 72 ?? 0f 00 70 6f ?? 01 00 0a 6f ?? 00 00 0a 6f ?? 00 00 0a 26 08 72 ?? 0f 00 70 6f ?? 00 00 0a 26 11 05 6f}  //weight: 3, accuracy: Low
        $x_1_3 = "NeptuneRAT V2" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AFPA_2147937027_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AFPA!MTB"
        threat_id = "2147937027"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0a 11 67 28 ?? 00 00 0a 6f ?? 00 00 0a 13 68 11 68 14 72 ?? ?? 02 70 16 8d ?? 00 00 01 14 14 14 28 ?? 00 00 0a 14 72 ?? ?? 02 70 18 8d ?? 00 00 01 13 6a 11 6a 16 14 a2 00 11 6a 17 14 a2 00 11 6a 14 14 14 28 ?? 00 00 0a 28 ?? 00 00 0a 0a 00 2a}  //weight: 4, accuracy: Low
        $x_2_2 = {0a a2 00 11 69 1e 11 4f 11 66 17 28 ?? 00 00 0a a2 00 11 69 1f 09 11 5a 11 66 17 28 ?? 00 00 0a a2 00 11 69 1f 0a 08 11 66 17 28 ?? 00 00 0a a2 00 11 69 1f 0b 11 04 11 66 17}  //weight: 2, accuracy: Low
        $x_1_3 = "FromBase64String" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AYB_2147937396_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AYB!MTB"
        threat_id = "2147937396"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "bitbucket.org/mcafee-online/hodh009/downloads/loader.bin" wide //weight: 2
        $x_1_2 = "ConsoleApp1\\obj\\Release\\ConsoleApp1.pdb" ascii //weight: 1
        $x_1_3 = "Debugger detected" wide //weight: 1
        $x_1_4 = "Sandbox detected" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AFQA_2147938118_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AFQA!MTB"
        threat_id = "2147938118"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0a 0a 06 03 28 ?? 00 00 06 6f ?? 00 00 0a 06 04 28 ?? 00 00 06 6f ?? 00 00 0a 06 17 6f ?? 00 00 0a 06 18 6f ?? 00 00 0a 06 06 6f ?? 00 00 0a 06 6f ?? 00 00 0a 6f ?? 00 00 0a 0b 02 73 ?? 00 00 0a 0c 08 07 16 73 ?? 00 00 0a 0d 73 ?? 00 00 0a 13 04 09 11 04 6f ?? 00 00 0a 11 04 6f ?? 00 00 0a 13 05 de 47}  //weight: 3, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_JKT_2147938382_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.JKT!MTB"
        threat_id = "2147938382"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {25 09 6f 24 00 00 0a 6f 28 00 00 0a 11 04 16 11 04 8e 69 6f 29 00 00 0a 13 05 28 10 00 00 0a 11 05 6f 12 00 00 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AOQA_2147938410_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AOQA!MTB"
        threat_id = "2147938410"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 0b 2b 25 72 ?? ?? 00 70 2b 21 2b 26 2b 2b 72 ?? ?? 00 70 2b 27 2b 2c 2b 31 2b 32 06 16 06 8e 69 6f ?? ?? 00 0a 0c de 41 07 2b d8 28 ?? ?? 00 0a 2b d8 6f ?? ?? 00 0a 2b d3 07 2b d2 28 ?? ?? 00 0a 2b d2 6f ?? ?? 00 0a 2b cd 07 2b cc 6f ?? ?? 00 0a 2b c7}  //weight: 5, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_APQA_2147938419_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.APQA!MTB"
        threat_id = "2147938419"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0a 13 04 11 04 17 6f ?? 04 00 0a 18 2c 18 11 04 18 6f ?? 04 00 0a 11 04 08 6f ?? 04 00 0a 11 04 09 6f ?? 04 00 0a 73 ?? 04 00 0a 13 05 11 05 11 04 6f ?? 04 00 0a 17 73 ?? 04 00 0a 13 06 11 06 02 16 02 8e 69 6f ?? 04 00 0a 11 06 6f ?? 04 00 0a de 0c}  //weight: 3, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SUBS_2147939385_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SUBS!MTB"
        threat_id = "2147939385"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {12 00 12 01 28 ?? 00 00 06 02 06 07 28 ?? 00 00 06 51 28 ?? 00 00 06 0c 03 08 28 ?? 00 00 06 51}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SLJ_2147939388_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SLJ!MTB"
        threat_id = "2147939388"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {1a 11 04 a2 25 1b 11 05 a2 28 ?? 00 00 0a 11 06 28 ?? 00 00 06 28 ?? 00 00 0a 13 07 11 07 28 ?? 00 00 0a 13 08}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAD_2147939774_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAD!MTB"
        threat_id = "2147939774"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {11 04 04 08 17 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? d6 13 04 08 17 d6 0c 08 11 06 31 e5}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_WQ_2147939947_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.WQ!MTB"
        threat_id = "2147939947"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {72 f6 08 00 70 11 05 6f 1c 00 00 0a 28 1d 00 00 0a 28 17 00 00 0a}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AJSA_2147940352_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AJSA!MTB"
        threat_id = "2147940352"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {16 13 05 2b 21 03 11 05 9a 28 ?? ?? 00 0a 20 a1 01 00 00 da b4 13 06 09 11 06 6f ?? ?? 00 0a 00 11 05 17 d6 13 05 11 05 11 04 31 d9 08 09 6f ?? ?? 00 0a 00 08 6f ?? ?? 00 0a 0a 2b 00 06 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_IZK_2147940694_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.IZK!MTB"
        threat_id = "2147940694"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {6f 5c 00 00 0a 06 07 16 07 8e b7 6f 5c 00 00 0a 7e 10 00 00 04 15 17 6f 63 00 00 0a 26 7e 10 00 00 04 06 6f 58 00 00 0a 16 06 6f 5d 00 00 0a b7 16 14 fe 06 1d 00 00 06 73 48 00 00 0a 14 6f 64 00 00 0a}  //weight: 3, accuracy: High
        $x_1_2 = "RunBotKiller" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AQW_2147940699_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AQW!MTB"
        threat_id = "2147940699"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {06 7e 01 00 00 04 7e 02 00 00 04 28 02 00 00 06 0d 07 7e 01 00 00 04 7e 02 00 00 04 28 02 00 00 06 13 04 28 05 00 00 0a 13 05 11 05 72 0b 00 00 70 28 06 00 00 0a 13 06 11 05 72 1f 00 00 70 08 28 07 00 00 0a 28 06 00 00 0a 13 07 11 06 09 28 08 00 00 0a 11 07 11 04 28 08 00 00 0a 11 06 28 09 00 00 0a 26 11 07}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_STUP_2147940712_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.STUP!MTB"
        threat_id = "2147940712"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {28 3c 00 00 0a 0c 03 7e ?? 00 00 04 73 3d 00 00 0a 0d 08 09 1f 20 6f 3e 00 00 0a 6f 3f 00 00 0a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ENJ_2147941314_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ENJ!MTB"
        threat_id = "2147941314"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {2b 17 06 07 6f 25 00 00 0a 28 26 00 00 0a 1f 1e 28 12 00 00 0a 07 17 58 0b 07 06 6f 20 00 00 0a 32 e0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZRY_2147941596_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZRY!MTB"
        threat_id = "2147941596"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 1c 11 1b 11 1b 6f ?? 00 00 0a 11 1b 6f ?? 00 00 0a 6f ?? 00 00 0a 17 73 ?? 00 00 0a 13 1d 11 1d 11 16 16 11 16 8e 69 6f ?? 00 00 0a 11 1d 6f ?? 00 00 0a de 0c}  //weight: 10, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAE_2147943150_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAE!MTB"
        threat_id = "2147943150"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {07 73 09 00 00 0a 13 09 11 09 11 08 16 73 0a 00 00 0a 13 0a 73 0b 00 00 0a 13 0b 00 11 0a 11 0b ?? ?? 00 00 0a 00 11 0b ?? ?? 00 00 0a 0d 00 de 0d 11 0b 2c 08 11 0b ?? ?? 00 00 0a 00 dc de 0d 11 0a 2c 08 11 0a ?? ?? 00 00 0a 00 dc de 0d}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAF_2147944124_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAF!MTB"
        threat_id = "2147944124"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {11 06 28 1f 00 00 0a ?? ?? 00 00 0a 13 0a 11 0a 72 39 00 00 70 ?? ?? 00 00 0a 2d 38 11 0a 72 43 00 00 70 ?? ?? 00 00 0a 2d 2a 11 0a 72 4d 00 00 70 ?? ?? 00 00 0a 2d 1c 11 0a 72 57 00 00 70 ?? ?? 00 00 0a 2d 0e 11 0a 72 61 00 00 70 ?? ?? 00 00 0a 2c 3d 73 22 00 00 0a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AF_2147944975_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AF!MTB"
        threat_id = "2147944975"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {06 7e 01 01 00 04 20 42 01 00 00 7e 01 01 00 04 20 42 01 00 00 91 7e 01 01 00 04 20 8c 01 00 00 91 61 20 ff 00 00 00 5f 9c 58 5a 0c 02 6f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AF_2147944975_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AF!MTB"
        threat_id = "2147944975"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {13 04 02 28 ?? 00 00 0a 0b ?? 13 09 38 ?? fe ff ff 11 04 75 ?? 00 00 01 07 74 ?? 00 00 1b 16 07 ?? ?? 00 00 1b 8e b7 6f ?? ?? 00 0a 28 ?? 01 00 06 0d}  //weight: 6, accuracy: Low
        $x_6_2 = "CreateDecryptor" ascii //weight: 6
        $x_6_3 = "DownloadFile" ascii //weight: 6
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AG_2147945002_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AG!MTB"
        threat_id = "2147945002"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {11 08 75 18 00 00 1b 16 91 7e c1 00 00 04 20 b1 01 00 00 7e c1 00 00 04 20 b1 01 00 00 91 7e c1 00 00 04 20 ?? ?? 00 00 91 61 20}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AG_2147945002_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AG!MTB"
        threat_id = "2147945002"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 06 02 7d ?? 00 00 04 06 03 7d ?? 00 00 04 16 02 7b ?? 00 00 04 6f ?? ?? 00 0a 28 ?? ?? 00 0a 06 fe ?? ?? 00 00 06 73 ?? ?? 00 0a 28 06 00 00 2b 2a}  //weight: 5, accuracy: Low
        $x_4_2 = {25 16 0f 01 28 ?? ?? 00 0a 9c 25 17 0f 01 28 ?? ?? 00 0a 9c 25 18 0f 01 28 ?? ?? 00 0a 9c 2a}  //weight: 4, accuracy: Low
        $x_1_3 = "GetPixel" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AG_2147945002_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AG!MTB"
        threat_id = "2147945002"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {20 30 75 00 00 28 ?? 00 00 0a 7e 10 00 00 04 6f ?? 00 00 0a 39 82 00 00 00 73 17 00 00 0a 0a 72 ?? 00 00 70 28 ?? 00 00 06 28 ?? 00 00 06 0b 07 8e 69 28 ?? 00 00 0a 72 ?? 00 00 70 28 ?? 00 00 0a 28 ?? 00 00 06 0c 06 08 16}  //weight: 6, accuracy: Low
        $x_2_2 = "CreateDecryptor" ascii //weight: 2
        $x_2_3 = "System.Net.Sockets" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ADYA_2147945151_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ADYA!MTB"
        threat_id = "2147945151"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {06 25 26 0b 07 28 ?? 01 00 06 25 26 04 28 ?? 01 00 06 25 26 28 ?? 00 00 06 25 26 0c 28 ?? 01 00 06 0d 09 08 28 ?? 01 00 06 00 09 20 d4 00 00 00 28 ?? 00 00 06 28 ?? 00 00 06 00 09 28 ?? 00 00 06 13 04 11 04 05 20 d8 00 00 00 28 ?? 00 00 06 05 8e 69 28 ?? 01 00 06 25 26 13 05 09 28 ?? 01 00 06 00 11 05 0a 2b 00 06 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AB_2147945980_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AB!MTB"
        threat_id = "2147945980"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {01 80 06 00 00 04 2b 11 7e 07 00 00 04 7e 06 00 00 04 16 91 6f 5f 00 00 0a 38 ab 00 00 00 7e 07 00 00 04 7e 06 00 00 04 16 06 6f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AB_2147945980_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AB!MTB"
        threat_id = "2147945980"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {02 11 04 11 05 6f ?? 00 00 0a 13 06 03 09 6f ?? 00 00 0a 59 13 07 09 17 8d 80 00 00 01 25 16 12 06 28 77 00 00 0a 9c 6f ?? 00 00 0a 00 11 07 17 59 25 13 07 16 fe 02 16 fe 01 13 10 11 10 2c 05 38 ee 00 00 00 09 17 8d 80 00 00 01 25 16 12 06 28 ?? 00 00 0a 9c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AB_2147945980_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AB!MTB"
        threat_id = "2147945980"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 11 05 11 06 6f ?? 00 00 0a 13 0a 03 07 6f ?? 00 00 0a 59 13 0b 07 12 0a 28 ?? 00 00 0a 6f ?? 00 00 0a 00 11 0b 17 59 25 13 0b 16 fe 02 16 fe 01 13 16 11 16 2c 05 38 ?? 00 00 00 08 6f ?? 00 00 0a 20 ff ff ff 7f 6a 5f 69 13 0c 11 0c 06 7b 8f 01 00 04 61 11 05 58 11 06 58 13 0d 11 0d 8c ?? 00 00 01 28 ?? 00 00 0a 00 07 12 0a 28 ?? 00 00 0a 6f ?? 00 00 0a 00 11 0b 17 59 25 13 0b 16 fe 02 16 fe 01 13 17 11 17 2c 02}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AB_2147945980_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AB!MTB"
        threat_id = "2147945980"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {20 f6 14 00 00 28 0c 02 00 06 72 01 00 00 70 73 8c 00 00 06 7e 6d 01 00 04 28 63 04 00 06 20 02 00 00 00 28 dd 01 00 06 39 7b ff ff ff 26}  //weight: 6, accuracy: High
        $x_3_2 = "ChimneySweep.Properties.Resources" ascii //weight: 3
        $x_7_3 = "ChimneySweep.DachForm+<>c__DisplayClass16_0+HbdlRN0VfGyHm36dTo" ascii //weight: 7
        $x_4_4 = "$a27b08b2-74fe-48ca-a25e-a2e4b92942f2" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AC_2147945981_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AC!MTB"
        threat_id = "2147945981"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {01 13 04 08 0e 04 0e 04 8e 69 12 05 11 07 11 07 8e 69 11 04 11 04 8e 69 12 08 16 28}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AC_2147945981_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AC!MTB"
        threat_id = "2147945981"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {0b 07 1f 20 8d 1e 00 00 01 25 d0 5a 00 00 04 28 32 00 00 0a 6f 91 00 00 0a 07 1f 10 8d 1e 00 00 01 25 d0 60 00 00 04 28 32 00 00 0a 6f 92 00 00 0a 06 07 6f 93 00 00 0a 17 73 6c 00 00 0a 25 02 16 02 8e 69 6f 94 00 00 0a 6f 95 00 00 0a 06 28 7a 00 00 06 28 ca 00 00 06 2a}  //weight: 6, accuracy: High
        $x_2_2 = "ProcessHollowing" ascii //weight: 2
        $x_2_3 = "victimProcessPath" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AD_2147945984_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AD!MTB"
        threat_id = "2147945984"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {59 91 61 06 09 20 0f 02 00 00 58 20 0e 02 00 00 59 18 59 18 58 06 8e 69 5d 1f}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AD_2147945984_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AD!MTB"
        threat_id = "2147945984"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "23"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {7e 0f 00 00 04 28 ?? 01 00 06 20 ?? 02 00 00 20 5a 02 00 00}  //weight: 6, accuracy: Low
        $x_4_2 = "Google Chrome" ascii //weight: 4
        $x_3_3 = "x.exe" wide //weight: 3
        $x_2_4 = "FromBase64String" ascii //weight: 2
        $x_2_5 = "GZipStream" ascii //weight: 2
        $x_2_6 = "CreateDecryptor" ascii //weight: 2
        $x_2_7 = "DownloadString" ascii //weight: 2
        $x_2_8 = "$e3a429a9-937e-4008-b498-560debac4351" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AE_2147945985_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AE!MTB"
        threat_id = "2147945985"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {01 13 05 1f 0f 13 0a 1f 17 13 0d 1f 4e 13 13 20 15 01 00 00 13 16 20 1c 01 00 00 13 19 38}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AE_2147945985_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AE!MTB"
        threat_id = "2147945985"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0a 2c 04 14 0a de 20 02 28 ?? 00 00 0a 0a de 17 de 15}  //weight: 6, accuracy: Low
        $x_4_2 = "GavaRAT" ascii //weight: 4
        $x_3_3 = "malware" wide //weight: 3
        $x_3_4 = "sandbox" wide //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GVC_2147946062_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GVC!MTB"
        threat_id = "2147946062"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {28 27 00 00 06 25 13 07 1c 5e}  //weight: 2, accuracy: High
        $x_2_2 = {28 27 00 00 06 25 0d 1b 5e}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_MSIL_XWorm_EHUA_2147946277_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.EHUA!MTB"
        threat_id = "2147946277"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {58 06 09 06 8e 69 5d 1f 19 58 1f 19 59 91 08 09 08 8e 69 5d 1b 58 1b 58 1f 0b 58 1f 16 59 1c 58 1b 59 91 61 06 09 20 10 02 00 00 58 20 0f 02 00 00 59 19 59}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AOZA_2147946401_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AOZA!MTB"
        threat_id = "2147946401"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {05 0e 04 0e 06 0e 08 17 1f 40 28 ?? 00 00 06 0a 06 0e 05 0e 07 20 00 02 00 00 23 66 66 66 66 66 66 e6 3f 28 ?? 00 00 06 0b}  //weight: 5, accuracy: Low
        $x_2_2 = {02 03 04 06 07 17 28 ?? 00 00 06 06 07 0e 06 0e 08 1f 0f 17 28}  //weight: 2, accuracy: Low
        $x_2_3 = {06 05 0e 04 23 00 00 00 00 a3 e1 b1 41 17 28 ?? 00 00 06 0b 02 03 04 06 07 05 0e 04 0e 05 23 33 33 33 33 33 33 d3 3f 28}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ARZA_2147946529_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ARZA!MTB"
        threat_id = "2147946529"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0a 0b 07 03 6f ?? 00 00 0a 07 04 6f ?? 00 00 0a 07 17 6f ?? 00 00 0a 07 18 6f ?? 00 00 0a 07 6f ?? 00 00 0a 0c 06 73 ?? 00 00 0a 0d 09 08 16 73 ?? 00 00 0a 13 04 73 ?? 00 00 0a 13 05 11 04 11 05 6f ?? 00 00 0a 11 05 6f ?? 00 00 0a 13 06 de 36}  //weight: 4, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
        $x_1_4 = "DecryptFromBase64" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AYZA_2147946826_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AYZA!MTB"
        threat_id = "2147946826"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {05 0e 04 0e 06 0e 08 17 1f 30 28 ?? 00 00 06 0a 06 0e 05 0e 07 20 00 01 00 00 23 00 00 00 00 00 00 e8 3f 28 ?? 00 00 06 0b}  //weight: 4, accuracy: Low
        $x_2_2 = {02 03 04 06 07 17 28 ?? 00 00 06 06 07 0e 06 0e 08 1f 12 17 28 ?? 00 00 06 2a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AGAB_2147947124_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AGAB!MTB"
        threat_id = "2147947124"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {ff ff ff 11 08 74 ?? 00 00 1b 11 09 11 07 11 0a 25 17 58 13 0a 91 08 61 d2 9c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AIAB_2147947150_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AIAB!MTB"
        threat_id = "2147947150"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {ff ff ff 11 08 75 02 00 00 1b 11 09 11 07 11 0a 25 17 58 13 0a 91 08 61 d2 9c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ENXO_2147947294_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ENXO!MTB"
        threat_id = "2147947294"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {13 04 2b 7b 11 04 ?? ?? ?? ?? ?? ?? ?? 00 00 0a 13 05 11 05 14 ?? ?? ?? ?? ?? 17 ?? ?? ?? ?? ?? 25 16 06 a2 25 13 07 14 14 17 ?? ?? ?? ?? ?? 25 16 17 9c 25}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AOAB_2147947382_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AOAB!MTB"
        threat_id = "2147947382"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 00 11 02 02 11 02 91 11 03 11 02 11 03 28 ?? 00 00 06 5d 6f ?? 00 00 0a 61 d2 9c 20}  //weight: 5, accuracy: Low
        $x_2_2 = {11 02 17 58 13 02 20}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ADBB_2147947728_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ADBB!MTB"
        threat_id = "2147947728"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 0a 06 17 6f ?? 00 00 0a 06 18 6f ?? 00 00 0a 06 03 04 6f ?? 00 00 0a 0b 07 02 16 02 8e 69 6f ?? 00 00 0a 0c de 0a}  //weight: 5, accuracy: Low
        $x_2_2 = {13 0b 11 0b 16 20 c2 00 00 00 9c 11 0b 17 1f 14 9c 11 0b 2b 13 17 8d ?? 00 00 01 13 0c 11 0c 16 20 c3 00 00 00 9c 11 0c}  //weight: 2, accuracy: Low
        $x_2_3 = {72 87 00 00 70 28 ?? 00 00 0a 72 e1 00 00 70 28 ?? 00 00 0a 28 ?? 00 00 06 28 ?? 00 00 06 13 08 16 8d ?? 00 00 01 13 09 02 8e 69 16 30 08 16 8d ?? 00 00 01 2b 18 02 16 9a 17 8d ?? 00 00 01 13 0f 11 0f 16 1f 20 9d 11 0f 6f ?? 00 00 0a 13 09 de 03}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXC_2147948424_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXC!MTB"
        threat_id = "2147948424"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {13 05 1d 28 09 00 00 0a 13 06 11 06 72 12 a6 01 70 28 0a 00 00 0a 13 07 11 07 11 05 28 0b 00 00 0a 00 11 07 28 0c 00 00 0a 26 00 de 12}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXC_2147948424_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXC!MTB"
        threat_id = "2147948424"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 7b 9c 00 00 04 02 7b ?? 00 00 04 02 7b ?? 00 00 04 6f ?? 01 00 0a 7d ?? 00 00 04 02 02 7b ?? 00 00 04 02 7b ?? 00 00 04 6f ?? ?? 00 0a 59 7d ?? 00 00 04 72 ?? 08 00 70 0a 2b 00 06 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ATW_2147948426_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ATW!MTB"
        threat_id = "2147948426"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {8e b7 6f 6e 00 00 0a 7e 10 00 00 04 15 17 6f 76 00 00 0a 26 7e 10 00 00 04 06 6f 6a 00 00 0a 16 06 6f 6f 00 00 0a b7 16 14 fe 06 26 00 00 06 73 37 00 00 0a 14 6f 77 00 00 0a}  //weight: 2, accuracy: High
        $x_2_2 = {02 7b 31 00 00 04 02 7b 32 00 00 04 28 af 00 00 0a 6f 36 00 00 0a 1b 8d 2d 00 00 01 13 04 11 04 16 72 bd 07 00 70 a2 11 04 17 02 7b 31 00 00 04 a2 11 04 18 72 ed 07 00 70 a2 11 04 19 7e 29 00 00 04 73 28 00 00 0a 7e 29 00 00 04 8e b7 6f 2e 00 00 0a 9a a2 11 04 1a 72 9e 08 00 70 a2 11 04 28 7f 00 00 0a 0b 28 d2 00 00 0a 07 6f d3 00 00 0a 0a 08 06 16 06 8e b7 16 6f d4 00 00 0a 26 20 c4 09 00 00 28 1f 00 00 0a 08 6f 7d 00 00 0a de 0e}  //weight: 2, accuracy: High
        $x_2_3 = {9a 28 42 00 00 0a 28 88 00 00 0a 0b 73 89 00 00 0a 0c 08 06 18 9a 07 6f 8a 00 00 0a 07 28 8b 00 00 0a 26}  //weight: 2, accuracy: High
        $x_2_4 = "-ExecutionPolicy Bypass -File " wide //weight: 2
        $x_2_5 = "OfflineKeylogger Not Enabled" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AGBB_2147948633_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AGBB!MTB"
        threat_id = "2147948633"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {07 11 07 8f 1e 00 00 01 25 47 06 61 d2 52 11 07 17 58 13 07 11 07 07 8e 69 32 e5}  //weight: 5, accuracy: High
        $x_5_2 = {16 0d 2b 11 07 09 8f 17 00 00 01 25 47 06 61 d2 52 09 17 58 0d 09 07 8e 69 32 e9}  //weight: 5, accuracy: High
        $x_5_3 = {08 11 05 8f 18 00 00 01 25 47 07 61 d2 52 11 05 17 58 13 05 11 05 08 8e 69 32 e5}  //weight: 5, accuracy: High
        $x_5_4 = {16 0b 2b 11 06 07 8f 1a 00 00 01 25 47 03 61 d2 52 07 17 58 0b 07 06 8e 69 32 e9}  //weight: 5, accuracy: High
        $x_5_5 = {16 0b 2b 11 06 07 8f 1b 00 00 01 25 47 03 61 d2 52 07 17 58 0b 07 06 8e 69 32 e9}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_MSIL_XWorm_BAG_2147949077_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAG!MTB"
        threat_id = "2147949077"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {73 11 00 00 0a 13 04 38 00 00 00 00 00 11 04 11 03 16 73 16 00 00 0a 13 05 38 00 00 00 00 00 73 08 00 00 0a 13 06 38 00 00 00 00 00 11 05 11 06 ?? ?? 00 00 0a 38 00 00 00 00 11 06 ?? ?? 00 00 0a 13 07 38 00 00 00 00 dd ca 00 00 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAH_2147949080_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAH!MTB"
        threat_id = "2147949080"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {02 73 0b 00 00 0a 0c 08 07 16 73 0c 00 00 0a 0d 73 0d 00 00 0a 13 04 09 11 04 ?? ?? 00 00 0a 11 04 ?? ?? 00 00 0a 13 05 de 34}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GAP_2147949245_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GAP!MTB"
        threat_id = "2147949245"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "XWormClient" ascii //weight: 3
        $x_1_2 = "AddClipboardFormatListener" ascii //weight: 1
        $x_1_3 = "GetKeyboardLayout" ascii //weight: 1
        $x_1_4 = "get_StartupPath" ascii //weight: 1
        $x_1_5 = "CreateEncryptor" ascii //weight: 1
        $x_1_6 = "SetThreadExecutionState" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SLGF_2147949347_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SLGF!MTB"
        threat_id = "2147949347"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {16 8d 04 00 00 01 28 03 00 00 0a 26 de 14 26 7e 01 00 00 04 28 02 00 00 06 0a 06 28 04 00 00 06 de 00}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ENUW_2147949717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ENUW!MTB"
        threat_id = "2147949717"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {00 fe 09 00 00 7b de 01 00 04 fe 0c 02 00 fe 0c 02 00 d2 9c 00 fe 0c 02 00 20 01 00 00 00 58 fe 0e 02 00 fe 0c 02 00 20 00 01 00 00 fe 04 fe 0e 03 00 fe 0c 03 00 3a c5 ff ff ff}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ANDB_2147950307_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ANDB!MTB"
        threat_id = "2147950307"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 2c 38 06 6f ?? 00 00 0a 0b 07 15 33 02 de 49 03 18 18 73 ?? 00 00 0a 0c 2b 0b 08 11 04 07 61 d2 6f ?? 00 00 0a 06 6f ?? 00 00 0a 25 13 04 15 33 e9}  //weight: 5, accuracy: Low
        $x_2_2 = {1f 0b 11 2a 58 11 27 1d 58 61 d2 13 21 11 1c 16 91 11 1c 18 91 1e 62 60 11 21 19 62 58 13 1f 16 13 09}  //weight: 2, accuracy: High
        $x_2_3 = {11 18 d2 13 2c 11 18 1e 63 d1 13 18 11 17 11 09 91 13 22 11 17 11 09 11 22 11 27 61 19 11 21 58 61 11 2c 61 d2 9c 11 22 13 21 11 09 17 58 13 09}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZWP_2147950611_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZWP!MTB"
        threat_id = "2147950611"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 08 11 09 17 58 1d 5a 07 11 07 11 09 58 07 8e 69 5d 94 61 58 13 08 02 11 07 11 09 6f ?? 00 00 0a 13 0a 04 03 6f ?? 00 00 0a 59 13 0b 11 0b}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_NITF_2147950977_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.NITF!MTB"
        threat_id = "2147950977"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {02 70 0b 06 28 ?? 00 00 0a 0c 28 ?? 00 00 0a 07 28 ?? 00 00 0a 6f ?? 00 00 0a 0d 08 09 28 ?? 00 00 06 13 04 11 04 28 ?? 00 00 06 13 05 28 ?? 00 00 0a 28 ?? 00 00 0a 13 0b 12 0b fe 16 11 00 00 01 6f ?? 00 00 0a 28 ?? 00 00 0a 13 06 11 06}  //weight: 2, accuracy: Low
        $x_1_2 = {04 2b 42 08 6f ?? 00 00 0a 13 05 08 11 05 6f ?? 00 00 0a 13 06 28 ?? 00 00 0a 11 06 6f ?? 00 00 0a 13 07 08 6f ?? 00 00 0a 13 08 08 11 08 6f ?? 00 00 0a 13 09 06 11 07 11 09 6f ?? 00 00 0a 11 04 17 58 13 04 11 04 09 32 b9}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AEEB_2147951081_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AEEB!MTB"
        threat_id = "2147951081"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 0a 06 20 00 01 00 00 6f ?? 00 00 0a 06 03 6f ?? 00 00 0a 06 04 6f ?? 00 00 0a 06 17 6f ?? 00 00 0a 06 18 6f ?? 00 00 0a 06 6f ?? 00 00 0a 0b 07 02 16 02 8e 69 6f ?? 00 00 0a 0c de 14}  //weight: 5, accuracy: Low
        $x_2_2 = {06 0a 06 03 7d ?? 00 00 04 02 06 fe ?? ?? 00 00 06 73 ?? 00 00 0a 28 ?? 00 00 2b 28 ?? 00 00 2b 2a}  //weight: 2, accuracy: Low
        $x_1_3 = "FromBase64String" ascii //weight: 1
        $x_1_4 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZKO_2147951577_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZKO!MTB"
        threat_id = "2147951577"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {11 05 17 d6 13 05 11 07 14 72 83 5a 00 70 18 8d ?? 00 00 01 25 17 17 8d ?? 00 00 01 25 16 07 a2 a2 14 14 14 28 ?? 00 00 0a 28 ?? 00 00 0a 13 08 11 08 74 ?? 00 00 01 13 09 11 09 6f ?? 00 00 0a 1f 18 9a 13 04}  //weight: 6, accuracy: Low
        $x_4_2 = {04 1c 5d 2c 03 03 2b 07 03 20 b7 00 00 00 61 b4 0a 2b 00 06 2a}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZPO_2147951889_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZPO!MTB"
        threat_id = "2147951889"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {17 58 1f 25 5a 11 0a 17 58 1f 65 5a 61 07 61 13 0b 11 0b 11 09 23 00 00 00 00 00 40 8f 40 5a 69 61 13 0b 02 11 07 11 0a 6f ?? 00 00 0a 13 0c 04 03 6f ?? 00 00 0a 59 13 0d}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAI_2147951953_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAI!MTB"
        threat_id = "2147951953"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {07 07 1f 0d 62 61 0b 07 07 1f 11 63 61 0b 07 07 1b 62 61 0b 11 08 17 58 13 08 11 08 1a 32 e1}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GAPA_2147951971_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GAPA!MTB"
        threat_id = "2147951971"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {61 11 05 61 13 0f 07 11 0f 28 ?? 02 00 0a 28 ?? 02 00 0a 28}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GAPB_2147951972_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GAPB!MTB"
        threat_id = "2147951972"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {02 08 02 08 91 03 08 03 8e 69 5d 91 61 9c 08}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_FPZ_2147952174_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.FPZ!MTB"
        threat_id = "2147952174"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 17 17 6f ?? 00 00 0a 28 ?? 00 00 0a 1c 62 02 18 17 6f ?? 00 00 0a 28 ?? 00 00 0a 19 62 60 02 19 17 6f ?? 00 00 0a 28 ?? 00 00 0a 60 d2 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAK_2147952679_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAK!MTB"
        threat_id = "2147952679"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {09 11 07 02 11 07 91 08 11 07 08 8e 69 5d 91 61 d2 9c 11 07 17 58 13 07 11 07 02 8e 69 32 e1}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_TWZ_2147953329_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.TWZ!MTB"
        threat_id = "2147953329"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {12 0c 28 14 00 00 0a 13 07 11 06 12 07 28 15 00 00 0a 28 11 00 00 0a 13 08 11 08 12 07 28 16 00 00 0a 28 17 00 00 0a 11 08 28 18 00 00 0a 6f 19 00 00 0a 72 10 d1 02 70 28 1a 00 00 0a 2c 48 73 1b 00 00 0a 13 09 11 09 11 08 6f 1c 00 00 0a 11 09 17 6f 1d 00 00 0a 11 09 17 6f 1e 00 00 0a 11 09 17 6f 1f 00 00 0a 11 09 72 1a d1 02 70 6f 20 00 00 0a 11 09 28 21 00 00 0a 13 0a 11 0a 2c 07 11 0a 6f 22 00 00 0a 12 0c 28 23 00 00 0a 3a 6d ff ff ff}  //weight: 2, accuracy: High
        $x_2_2 = {0a 72 b6 d0 02 70 0b 06 28 0b 00 00 0a 0c 28 0c 00 00 0a 07 28 0b 00 00 0a 6f 0d 00 00 0a 0d 08 09 28 03 00 00 06 13 04 11 04 28 04 00 00 06 13 05 28 0e 00 00 0a 28 0f 00 00 0a 13 0b 12 0b fe 16 11 00 00 01 6f 10 00 00 0a 28 11 00 00 0a 13 06 11 06 28 12 00 00 0a 26 11 05 6f 13 00 00 0a 13 0c}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_TWK_2147953336_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.TWK!MTB"
        threat_id = "2147953336"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_3_1 = {28 1c 00 00 0a 72 0d 00 00 70 28 1d 00 00 0a 0a 06 28 1e 00 00 0a 2d 18 06 02 28 0b 00 00 06 28 06 00 00 06 28 1f 00 00 0a 06 28 20 00 00 0a 26 28 1c 00 00 0a 72 2d 00 00 70 28 1d 00 00 0a 0b 07 02 28 0c 00 00 06 28 06 00 00 06 28 1f 00 00 0a 07 28 20 00 00 0a 26 02 28 21 00 00 0a 2a}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SLPA_2147953393_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SLPA!MTB"
        threat_id = "2147953393"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {72 25 00 00 70 0a 17 13 06 28 2c 00 00 0a 06 28 2d 00 00 0a 6f 2e 00 00 0a 0a 11 06 17 d6 13 06 11 06 18 31 e4}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SLDO_2147953618_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SLDO!MTB"
        threat_id = "2147953618"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {72 41 00 00 70 72 8b 00 00 70 6f 33 00 00 0a 72 8f 00 00 70 72 cd 00 00 70 6f 33 00 00 0a 72 d1 00 00 70 72 07 01 00 70 6f 33 00 00 0a 0d 09 28 34 00 00 0a 13 04 28 35 00 00 0a 11 04 6f 36 00 00 0a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AGHB_2147954422_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AGHB!MTB"
        threat_id = "2147954422"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 11 3e 11 3f 6f ?? 00 00 0a 13 41 04 03 6f ?? 00 00 0a 59 13 42 11 42 13 43 11 43 19 fe 02 13 49 11 49 2c 03 19 13 43 11 43 16 fe 04 13 4a 11 4a 2c 03 16 13 43 11 0e 16 5f 13 44 11 44 19 5d 13 45 17 11 44 58 19 5d 13 46 18 11 44 58 19 5d 13 47 19 8d ?? 00 00 01 13 48 11 48 16 12 41 28 ?? 00 00 0a 9c 11 48 17 12 41 28 ?? 00 00 0a 9c 11 48 18 12 41 28 ?? 00 00 0a 9c}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AH_2147954441_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AH!MTB"
        threat_id = "2147954441"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {20 e1 2b ad de 20 56 eb 52 21 61 66 20 03 00 00 00 63 20 d9 8b 4a 12 66 20 01 00 00 00 63 20 f4 45 25 09 58 20 1b 5e e1 05}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AH_2147954441_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AH!MTB"
        threat_id = "2147954441"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 0c 11 0d 6f ?? 00 00 0a 13 0e 11 06 11 0b 12 0e 28 ?? 00 00 0a 9c 11 0b 17 58 11 05 fe 04 13 10 11 10 2c 0e 11 06 11 0b 17 58 12 0e 28 ?? 00 00 0a 9c 11 0b 18 58 11 05 fe 04 13 11 11 11 2c 0e 11 06 11 0b 18 58 12 0e}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AH_2147954441_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AH!MTB"
        threat_id = "2147954441"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {02 28 19 00 00 06 28 21 00 00 06 13 04 11 04 8e 69 28 42 00 00 0a 72 79 00 00 70 28 43 00 00 0a 28 19 00 00 06 13 05 09 11 05 16 11 05 8e 69 6f 3c 00 00 0a 00 09 11 04 16 11 04 8e 69 6f 3c 00 00 0a 00 7e 03 00 00 04 15 17 6f 44 00 00 0a 26 7e 03 00 00 04 09 6f 38 00 00 0a 16 09}  //weight: 6, accuracy: High
        $x_2_2 = "_CASH_218.exe" ascii //weight: 2
        $x_2_3 = "Sleep" ascii //weight: 2
        $x_2_4 = "Select * from AntivirusProduct" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZMM_2147954565_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZMM!MTB"
        threat_id = "2147954565"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 05 11 06 9a 0c 08 12 03 28 ?? 00 00 0a 2c 17 06 09 7e ?? 00 00 04 61 d1 13 07 12 07 28 ?? 00 00 0a 6f ?? 00 00 0a 11 06 17 58 13 06 11 06 11 05 8e 69 32 cb}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AVHB_2147955014_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AVHB!MTB"
        threat_id = "2147955014"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {04 02 7b 5e 00 00 04 7b 57 00 00 04 02 7b 5d 00 00 04 03 6f ?? 00 00 0a 0a 2b 00 06 2a}  //weight: 4, accuracy: Low
        $x_2_2 = {0a 0b 07 72 25 0d 00 70 28 ?? 00 00 0a 0c 08 2c 29 00 19 8d ?? 00 00 01 25 16 0f 01 28 ?? 00 00 0a 9c 25 17 0f 01 28 ?? 00 00 0a 9c 25 18 0f 01 28 ?? 00 00 0a 9c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SPQR_2147955210_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SPQR!MTB"
        threat_id = "2147955210"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {04 1b 5d 2c 03 03 2b 07 03 20 ?? 00 00 00 61 b4 0a 2b 00 06 2a}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AEIB_2147955280_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AEIB!MTB"
        threat_id = "2147955280"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {0a 0a 06 17 6f ?? 00 00 0a 06 18 6f ?? 00 00 0a 06 03 04 6f ?? 00 00 0a 0b 07 02 16 02 8e 69 6f ?? 00 00 0a 0c de 0a}  //weight: 6, accuracy: Low
        $x_2_2 = {02 8e 69 16 30 08 16 8d ?? 00 00 01 2b 18 02 16 9a 17 8d ?? 00 00 01 13}  //weight: 2, accuracy: Low
        $x_2_3 = {0a 0b 06 16 73 ?? 00 00 0a 0c 08 07 6f ?? 00 00 0a de 0a 08 2c 06 08 6f ?? 00 00 0a dc 07 6f ?? 00 00 0a 0d de 14}  //weight: 2, accuracy: Low
        $x_1_4 = "FromBase64String" ascii //weight: 1
        $x_1_5 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AHIB_2147955368_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AHIB!MTB"
        threat_id = "2147955368"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 06 17 6f ?? 00 00 0a 06 18 6f ?? 00 00 0a 06 03 04 6f ?? 00 00 0a 0b 07 02 16 02 8e 69 6f ?? 00 00 0a 0c de 0a}  //weight: 5, accuracy: Low
        $x_2_2 = "xxxxxxxxxxxxxxxxxxxxxxxxxxxx.exe" wide //weight: 2
        $x_1_3 = "FromBase64String" ascii //weight: 1
        $x_1_4 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZDL_2147955514_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZDL!MTB"
        threat_id = "2147955514"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 28 1f 49 5a 61 11 0a 11 0b 58 20 ff 00 00 00 5f 61 13 29 00 02 11 27 11 28 6f ?? 00 00 0a 13 2a 03 06 6f ?? 00 00 0a 59 13 2b 11 2b 13 2c 11 2c 19 fe 02}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AKIB_2147955670_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AKIB!MTB"
        threat_id = "2147955670"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {13 04 11 04 39 ?? 00 00 00 07 16 6f ?? 00 00 0a 14 72 ?? ?? 00 70 17 8d ?? 00 00 01 25 16 06 17 8d ?? 00 00 01 25 16 09 a2 14 28 ?? 00 00 0a 20 ?? 00 00 00 8c ?? 00 00 01 28 ?? 00 00 0a a2 14 14 14 17 28 ?? 00 00 0a 26 00 09 13 05 11 05}  //weight: 4, accuracy: Low
        $x_2_2 = {09 06 14 72 ?? ?? 00 70 16 8d ?? 00 00 01 14 14 14 28 ?? 00 00 0a 17 8c ?? 00 00 01 28 ?? 00 00 0a 16 8c ?? 00 00 01 15}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAL_2147955941_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAL!MTB"
        threat_id = "2147955941"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {73 20 00 00 0a 0a 06 72 eb 00 00 70 6f 21 00 00 0a 06 72 09 01 00 70 02 72 a4 01 00 70 28 22 00 00 0a 6f 23 00 00 0a 06 17 6f 24 00 00 0a 06 28 25 00 00 0a 6f 26 00 00 0a 28 05 00 00 0a 6f 27 00 00 0a 72 aa 01 00 70 28 28 00 00 0a 2a 18 8d 0e 00 00 01 13 05 11 05 16 72 b4 01 00 70 a2 11 05 17 72 10 02 00 70 a2 11 05 13 06 16 13 07 2b 5e}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AYIB_2147955958_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AYIB!MTB"
        threat_id = "2147955958"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {02 8e 69 8d 06 00 00 01 0a 16 0b 2b 13 06 07 02 07 91 03 07 03 8e 69 5d 91 61 d2 9c 07 17 58 0b 07 02 8e 69 32 e7 06 2a}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MCJ_2147956045_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MCJ!MTB"
        threat_id = "2147956045"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {70 72 6f 74 65 63 74 65 64 5f 6d 6f 64 69 66 69 65 64 5f 73 74 75 62 5f [0-60] 2e 70 73 31}  //weight: 2, accuracy: Low
        $x_1_2 = {1f 50 00 53 00 52 00 75 00 6e 00 73 00 70 00 61 00 63 00 65 00 2d 00 48 00 6f 00 73 00 74 00 01 05 75 00 69 00 00 0b 2d 00 77 00 61 00 69 00 74 00 01 11 2d 00 65 00 78 00 74 00 72 00 61 00 63 00 74}  //weight: 1, accuracy: High
        $x_1_3 = {43 72 65 64 65 6e 74 69 61 6c 5f 46 6f 72 6d 00 4d 6f 64 75 6c 65 4e 61 6d 65 53 70 61 63 65 00 43 52 45 44 55 49 5f 49 4e}  //weight: 1, accuracy: High
        $x_1_4 = {57 3f a2 1d 09 0b 00 00 00 fa 25 33 00 16 00 00 01}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MCK_2147956046_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MCK!MTB"
        threat_id = "2147956046"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {4d 00 61 00 73 00 6f 00 6e 00 43 00 6c 00 69 00 65 00 6e 00 74 00 2e 00 65 00 78 00 65}  //weight: 1, accuracy: High
        $x_1_2 = "e6f26942-ec0e-4767-8d42-f90067369570" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MCL_2147956047_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MCL!MTB"
        threat_id = "2147956047"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "475b07bb-1cc0-4963-b86f-63a28d4bcf67" ascii //weight: 1
        $x_1_2 = "opdmmimcoe.exe" ascii //weight: 1
        $x_1_3 = "7zS.sfx" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MCN_2147956105_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MCN!MTB"
        threat_id = "2147956105"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {11 04 11 06 02 11 06 91 11 05 61 d2 9c 11 06 17 58 13 06 11 06 02 8e 69 32 e6}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MCO_2147956106_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MCO!MTB"
        threat_id = "2147956106"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {1f 42 61 d1 6f ?? 00 00 0a 26 00 07 17 58 0b 07 02 6f ?? 00 00 0a fe 04 0d 09}  //weight: 1, accuracy: Low
        $x_1_2 = "662xmmstwlswvlpvvlvvmrlzl6" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MCP_2147956107_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MCP!MTB"
        threat_id = "2147956107"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0a 03 07 03 6f ?? 00 00 0a 5d 6f ?? 00 00 0a 61 d1 6f ?? 00 00 0a 26 07 17 58 0b 07 02 6f ?? 00 00 0a 32 d5}  //weight: 1, accuracy: Low
        $x_1_2 = "crypted.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AMTB_2147956303_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm!AMTB"
        threat_id = "2147956303"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "https://www.smithpropertysolutions.com/cry.exe" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AMTB_2147956303_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm!AMTB"
        threat_id = "2147956303"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "<GalaxyRAT>" ascii //weight: 1
        $x_1_2 = "MyComputer|..|Back" ascii //weight: 1
        $x_1_3 = "MyComputer|MyComputer|Current" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AGJB_2147956315_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AGJB!MTB"
        threat_id = "2147956315"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {11 05 11 11 11 11 11 11 11 06 5a 1f 0f 5f 58 20 ff 00 00 00 5f d2 9c}  //weight: 5, accuracy: High
        $x_2_2 = {06 11 13 11 16 1e 5a 1f 1f 5f 63 20 ff 00 00 00 5f d2}  //weight: 2, accuracy: High
        $x_2_3 = "Canada_Simulator" ascii //weight: 2
        $x_2_4 = "Star_generator.Properties.Resources" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AIJB_2147956375_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AIJB!MTB"
        threat_id = "2147956375"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {16 2d 1f 38 92 00 00 00 72 ?? ?? 00 70 38 8e 00 00 00 38 93 00 00 00 06 6f ?? ?? 00 0a 0b 14 0c 2b 3c 00 20 00 0c 00 00 28 ?? ?? 00 0a de 03 26 de 00 73 ?? ?? 00 0a 0d 09 72 ?? ?? 00 70 6f ?? ?? 00 0a 0c de 13}  //weight: 4, accuracy: Low
        $x_3_2 = {07 08 16 08 8e 69 6f ?? ?? 00 0a 13 04 de 48}  //weight: 3, accuracy: Low
        $x_1_3 = "FromBase64String" ascii //weight: 1
        $x_1_4 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ALJB_2147956481_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ALJB!MTB"
        threat_id = "2147956481"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {06 07 02 07 91 03 07 03 6f ?? 00 00 0a 5d 17 6f ?? 00 00 0a 28 ?? 00 00 0a 61 28 ?? 00 00 0a 9c 00 07 17 58 0b 07 02 8e 69 fe 04 0d 09 2d d0}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_APJB_2147956614_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.APJB!MTB"
        threat_id = "2147956614"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 11 0a 11 0b 6f ?? ?? 00 0a 13 27 12 27 28 ?? ?? 00 0a 13 17 20 ff 00 00 00 13 18 04 6f ?? ?? 00 0a 09 58 17 5f 2c 04 1f 10 2b 02 1f 10 13 19 05 11 04 61 18 5f 2c 03 1e 2b 01 1e 13 1a 16 13 1b 06 07 6f ?? ?? 00 0a 59 13 1c 11 17 11 19 1f 1f 5f 63 11 18 5f d2 13 1d 11 17 11 1a 1f 1f 5f 63 11 18 5f d2 13 1e 11 17 11 1b 1f 1f 5f 63 11 18 5f d2}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZMK_2147957479_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZMK!MTB"
        threat_id = "2147957479"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 08 02 08 91 20 d8 00 00 00 61 b4 9c 08 1a d6 0c 08 07 31 eb}  //weight: 5, accuracy: High
        $x_5_2 = {0d 09 8e 69 1f 18 fe 02 13 04 11 04 2c 2c 09 1f 18 9a 13 05 11 05 6f ?? 01 00 0a 28 ?? 00 00 2b 13 06 11 06 14 fe 03 13 07 11 07 2c 0b}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZPK_2147957583_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZPK!MTB"
        threat_id = "2147957583"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 11 06 11 07 6f ?? 00 00 0a 13 0a 03 07 6f ?? 00 00 0a 59 13 0b 07 12 0a 28 ?? 00 00 0a 6f ?? 00 00 0a 00 11 0b 17 59 25 13 0b 16 fe 02 16 fe 01}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ATLB_2147958153_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ATLB!MTB"
        threat_id = "2147958153"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {26 17 13 05 2b be 16 0a 11 06 1f 0a 93 11 06 1f 0a 93 59 13 05 2b ad 04 03 61 1f 0d 59 06 61}  //weight: 5, accuracy: High
        $x_2_2 = {59 13 0c 38 ?? fe ff ff 02 28 ?? 00 00 0a 13 07 28 ?? 00 00 0a 11 06 74 ?? 00 00 01 11 07 74 ?? 00 00 1b 16 11 07 74 ?? 00 00 1b 8e 69 6f ?? 00 00 0a 6f ?? 00 00 0a 0d}  //weight: 2, accuracy: Low
        $x_2_3 = {11 06 1f 66 93 20 99 15 00 00 59 13 05 2b 8d 18 2b f9 14 0b 11 06 1f 14 93 20 79 22 00 00 59 13 05}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAM_2147958405_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAM!MTB"
        threat_id = "2147958405"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {02 06 02 06 91 06 20 ff 00 00 00 5d 61 03 06 03 ?? ?? 00 00 0a 5d ?? ?? 00 00 0a 61 d2 9c 06 17 58 0a 06 02 8e 69 32 d8}  //weight: 2, accuracy: Low
        $x_1_2 = "GetMethod" ascii //weight: 1
        $x_1_3 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAM_2147958405_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAM!MTB"
        threat_id = "2147958405"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {00 07 14 fe 01 0d 09 2d 26 00 03 ?? ?? 00 00 0a 0c 00 07 08 ?? ?? 00 00 0a 00 00 de 10 08 14 fe 01 0d 09 2d 07 08 ?? ?? 00 00 0a 00 dc 00 00 00 de 10 07 14 fe 01 0d 09 2d 07 07 ?? ?? 00 00 0a 00 dc}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAM_2147958405_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAM!MTB"
        threat_id = "2147958405"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "41"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "$3fe8fa79-5dce-4503-ab23-464ea24babff" ascii //weight: 10
        $x_10_2 = "MuRLz6qCBGcpP0ryYoOXE1keWvKUt9gT9o8ORniMq6rF2fxrU6JYp" ascii //weight: 10
        $x_1_3 = "Software\\" ascii //weight: 1
        $x_10_4 = "7ShZGtYDNBN8Gu9TGWnLt8Gk2Jpngim3AcxQZcZA003DwmWeS1RgdDqa" ascii //weight: 10
        $x_10_5 = "vCBBXbBy5zUI3HzfBnhdMA2BBG3FUsjknuFwcIdfQ80ynRzInwb6OPbk" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AAMB_2147958467_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AAMB!MTB"
        threat_id = "2147958467"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 0b 07 09 6f ?? 00 00 0a 07 17 6f ?? 00 00 0a 07 18 6f ?? 00 00 0a 1f 10 8d ?? 00 00 01 0c 02 16 08 16 1f 10 28 ?? 00 00 0a 07 08 6f ?? 00 00 0a 73 ?? 00 00 0a 13 06 02 1f 10 02 8e b7 1f 10 da 73 ?? 00 00 0a 07 6f ?? 00 00 0a 16 73 ?? 00 00 0a 13 07 11 07 11 06 6f ?? 00 00 0a de 0c 11 07 2c 07 11 07 6f ?? 00 00 0a dc 11 06 6f ?? 00 00 0a 0a de 36 de 0c}  //weight: 5, accuracy: Low
        $x_5_2 = {0a 13 05 11 05 08 6f ?? 00 00 0a 11 05 07 6f ?? 00 00 0a 11 05 17 6f ?? 00 00 0a 11 05 18 6f ?? 00 00 0a 73 ?? 00 00 0a 13 06 02 1f 30 02 8e b7 1f 30 da 73 ?? 00 00 0a 11 05 6f ?? 00 00 0a 16 73 ?? 00 00 0a 13 07 11 07 11 06 6f ?? 00 00 0a de 0c 11 07 2c 07 11 07 6f ?? 00 00 0a dc 11 06 6f ?? 00 00 0a 0a de 1c de 0c}  //weight: 5, accuracy: Low
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*) and 1 of ($x_1_*))) or
            ((2 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_XWorm_AQMB_2147958770_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AQMB!MTB"
        threat_id = "2147958770"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {01 0c 09 16 8c ?? 00 00 01 08 6f ?? 00 00 0a 17 da 8c ?? 00 00 01 17 8c ?? 00 00 01 12 07 12 03 28 ?? 00 00 0a 2c 28 06 08 09 28 ?? 00 00 0a 16 6f ?? 00 00 0a 13 08 12 08 28 ?? 00 00 0a 6f ?? 00 00 0a 09 11 07 12 03 28 ?? 00 00 0a 2d d8 de 0f 25 28 ?? 00 00 0a 13 04 28 ?? 00 00 0a de 00 06 6f ?? 00 00 0a 0b 2b 00 07 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_FPP_2147959265_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.FPP!MTB"
        threat_id = "2147959265"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {fe 01 13 05 11 05 2c 12 07 11 04 06 11 04 91 20 c5 00 00 00 61 b4 9c 00 2b 0a 00 07 11 04 06 11 04 91 9c}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RR_2147959677_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RR!MTB"
        threat_id = "2147959677"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "XWormClient" ascii //weight: 1
        $x_1_2 = "ToBase64String" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RR_2147959677_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RR!MTB"
        threat_id = "2147959677"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "DownloadFile" ascii //weight: 1
        $x_1_2 = "ToBase64String" ascii //weight: 1
        $x_1_3 = "set_UseShellExecute" ascii //weight: 1
        $x_1_4 = "ClientSocket" ascii //weight: 1
        $x_5_5 = "XLogger" ascii //weight: 5
        $x_5_6 = "XWormClient&&" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_PGO_2147960309_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.PGO!MTB"
        threat_id = "2147960309"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "ratloader.exe" ascii //weight: 5
        $x_5_2 = "oLfpkhDLxMAPAhj2nPOA7wTUwDLhkGd9O2QK0" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXNB_2147960315_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXNB!MTB"
        threat_id = "2147960315"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {20 39 30 00 00 26 20 1f 00 00 00 fe 0e 04 00 20 19 00 00 00 fe 0e 05 00 fe 0c 04 00 fe 0c 05 00 58 fe 0e 04 00 fe 0c 04 00 20 30 00 00 00 3d 29 00 00 00 fe 0c 05 00 20 23 00 00 00 3f 1b 00 00 00 fe 0c 04 00 fe 0c 05 00 5a fe 0e 04 00 fe 0c 04 00 20 1c 00 00 00 3b 00 00 00 00 02 73 ?? 00 00 0a 0a 06 16 73 ?? 00 00 0a 0b 73 ?? 00 00 0a 0c 07 08 6f ?? 00 00 0a 08 6f ?? 00 00 0a 0d dd}  //weight: 5, accuracy: Low
        $x_2_2 = {20 39 30 00 00 26 20 27 00 00 00 fe 0e 01 00 20 34 00 00 00 fe 0e 02 00 fe 0c 01 00 fe 0c 02 00 58 fe 0e 01 00 fe 0c 01 00 20 26 00 00 00 3d 29 00 00 00 fe 0c 02 00 20 30 00 00 00 3f 1b 00 00 00 fe 0c 01 00 fe 0c 02 00 5a fe 0e 01 00 fe 0c 01 00 20 62 00 00 00 3b 00 00 00 00 16 8d ?? 00 00 01 28 ?? 00 00 0a 26 dd ?? 00 00 00 26 7e ?? 00 00 04 28 ?? 00 00 06 0a 06 28 ?? 00 00 06 dd}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AZNB_2147960317_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AZNB!MTB"
        threat_id = "2147960317"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {16 02 8e b7 17 59 0c 0b 2b 0f 02 07 02 07 91 1f 0a 61 d2 9c 07 1f 0a 58 0b 07 08 31 ed 02 2a}  //weight: 5, accuracy: High
        $x_2_2 = {0b 16 02 6f ?? 00 00 0a 17 59 0d 0c 2b 1f 07 02 08 6f ?? 00 00 0a 1f 0a 59 28 ?? 00 00 0a 28 ?? 00 00 0a 28 ?? 00 00 0a 0b 08 17 58 0c 08 09 31 dd 07 2a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AFOB_2147960415_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AFOB!MTB"
        threat_id = "2147960415"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {70 0c 06 28 ?? 00 00 0a 0d 07 28 ?? 00 00 0a 13 04 08 28 ?? 00 00 0a 13 05 73 ?? 00 00 0a 13 07 11 07 11 04 6f ?? 00 00 0a 11 07 11 05 6f ?? 00 00 0a 11 07 17 6f ?? 00 00 0a 11 07 18 6f ?? 00 00 0a 73 ?? 00 00 0a 13 08 11 08 11 07 6f ?? 00 00 0a 17 73 ?? 00 00 0a 13 09 11 09 09 16 09 8e 69 6f ?? 00 00 0a 11 09 6f ?? 00 00 0a 11 08 6f ?? 00 00 0a 13 06 de 0c}  //weight: 5, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AGOB_2147960437_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AGOB!MTB"
        threat_id = "2147960437"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 13 09 11 09 28 ?? 00 00 0a 72 ?? ?? 00 70 6f ?? 00 00 0a 6f ?? 00 00 0a 00 11 09 28 ?? 00 00 0a 72 ?? ?? 00 70 6f ?? 00 00 0a 6f ?? 00 00 0a 00 11 09 11 09 6f ?? 00 00 0a 11 09 6f ?? 00 00 0a 6f ?? 00 00 0a 13 0a 02 03 9a 28 ?? 00 00 0a 13 0b 11 0b 73 ?? 00 00 0a 13 0c 11 0c 11 0a 16 73 ?? 00 00 0a 13 0d 11 0d 73 ?? 00 00 0a 13 0e 00 11 0e 6f ?? 00 00 0a 0a 00 de 0d}  //weight: 5, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SVN_2147960762_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SVN!MTB"
        threat_id = "2147960762"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "XClient.exe" wide //weight: 2
        $x_2_2 = "rangeDecoder" ascii //weight: 2
        $x_2_3 = "PixelFormat" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SLWI_2147960969_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SLWI!MTB"
        threat_id = "2147960969"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {72 01 00 00 70 28 14 00 00 06 28 1d 00 00 0a 0b 1f 1a 28 1e 00 00 0a 72 ?? 00 00 70 28 1f 00 00 0a 0a 06 07 28 20 00 00 0a 28 21 00 00 0a 06 28 15 00 00 06}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ABW_2147961409_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ABW!MTB"
        threat_id = "2147961409"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 04 11 05 6f ?? 00 00 0a 13 06 06 7b ?? 00 00 04 6f ?? 00 00 0a 06 7b ?? 00 00 04 fe 04 13 07 11 07 2c 13 06 7b 73 00 00 04 12 06 28 3c 00 00 0a 6f 3d 00 00 0a 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZMJ_2147961731_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZMJ!MTB"
        threat_id = "2147961731"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {25 16 03 6f ?? 01 00 0a 0a 12 00 28 ?? 01 00 0a 9c 25 17 03 6f ?? 01 00 0a 0a 12 00 28 ?? 01 00 0a 9c 25 18 03 6f ?? 01 00 0a 0a 12 00 28 ?? 01 00 0a 9c 2a}  //weight: 6, accuracy: Low
        $x_5_2 = {04 03 02 7b ?? 00 00 04 7b ?? 00 00 04 02 7b ?? 00 00 04 03 6f ?? 01 00 0a 73 ?? 01 00 0a 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ABXW_2147961786_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ABXW!MTB"
        threat_id = "2147961786"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {5b 03 02 7b ?? 00 00 04 5d 6f ?? 00 00 0a 13 00 38 ?? 00 00 00 38 ?? 00 00 00 38 ?? 00 00 00 19 8d ?? 00 00 01 25 16 12 00 28 ?? 00 00 0a 9c 25 17 12 00 28 ?? 00 00 0a 9c 25 18 12 00 28 ?? 00 00 0a 9c 13 01}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ABXW_2147961786_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ABXW!MTB"
        threat_id = "2147961786"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 11 07 11 08 6f ?? 00 00 0a 13 0b 05 39 ?? 01 00 00 11 0b 73 ?? 00 00 06 13 0f 7e ?? 00 00 04 2d 25}  //weight: 5, accuracy: Low
        $x_5_2 = {13 0c 12 0b 28 ?? 00 00 0a 13 0d 12 0b 28 ?? 00 00 0a 13 0e 08 11 0c 11 07 11 08 58 6f ?? 00 00 06 13 0c 08 11 0d 11 08 11 07 58 6f ?? 00 00 06 13 0d 08 11 0e 11 07 11 08 61}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAN_2147962393_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAN!MTB"
        threat_id = "2147962393"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {07 11 04 07 11 04 91 09 11 04 09 8e 69 5d 91 61 d2 9c 11 04 17 58 13 04 11 04 07 8e 69 32 e1 07 73 15 00 00 0a 13 06 11 06 16 73 16 00 00 0a 13 07 73 0e 00 00 0a 13 08 11 07 11 08}  //weight: 2, accuracy: High
        $x_1_2 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAN_2147962393_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAN!MTB"
        threat_id = "2147962393"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 05 11 04 ?? ?? 00 00 0a 17 73 4d 00 00 0a 13 06 11 06 09 16 09 8e 69 ?? ?? 00 00 0a 11 06 ?? ?? 00 00 0a de 10 11 07 2c 0b 11 06 2c 07 11 06 ?? ?? 00 00 0a dc 11 05 ?? ?? 00 00 0a 13 08 de 41 11 07 2c 0b 11 05 2c 07 11 05 ?? ?? 00 00 0a dc}  //weight: 5, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AHQB_2147962596_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AHQB!MTB"
        threat_id = "2147962596"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 8e 69 18 da 0b 73 ?? ?? 00 0a 0c 73 ?? ?? 00 0a 0d 07 13 04 16 13 05 2b 1e 03 11 05 9a 28 ?? ?? 00 0a 1f 7c da b4 13 06 09 11 06 6f ?? ?? 00 0a 00 11 05 17 d6 13 05 11 05 11 04 31 dc 08 09 6f ?? ?? 00 0a 00 08 6f ?? ?? 00 0a 0a 2b 00 06 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AYC_2147962666_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AYC!MTB"
        threat_id = "2147962666"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_7_1 = {16 0b 2b 11 06 07 02 07 6f ?? 00 00 0a 03 61 d1 9d 07 17 58 0b 07 02 6f ?? 00 00 0a 32 e6 06 73 ?? 00 00 0a 2a}  //weight: 7, accuracy: Low
        $x_3_2 = "DEEDSHGFHC.Resources" ascii //weight: 3
        $x_1_3 = "aaa.exe" wide //weight: 1
        $x_1_4 = "File Google.exe" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GHT_2147962675_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GHT!MTB"
        threat_id = "2147962675"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {13 04 02 28 ?? 00 00 0a 0b 1a 13 09 38 ?? fe ff ff 11 04 75 ?? 00 00 01 07 75 ?? 00 00 1b 16 07 75 ?? 00 00 1b 8e b7 6f ?? 01 00 0a 28}  //weight: 10, accuracy: Low
        $x_1_2 = "RijndaelManaged" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_WSA_2147962748_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.WSA!MTB"
        threat_id = "2147962748"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0e 04 17 59 13 07 1f 0f 13 10 38 5b fe ff ff 11 06 74 ?? 00 00 1b 11 07 8f 4a 00 00 01 25 71 4a 00 00 01 11 07 0e 04 58 05 59 20 ff 00 00 00 5f d2 61 d2 81 4a 00 00 01 1c 13 10 38 2a fe ff ff 11 07 17 59 13 07 1f 0f 13 10 38 1b fe ff ff}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_DX_2147962907_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.DX!MTB"
        threat_id = "2147962907"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "ActivatePong" ascii //weight: 1
        $x_1_2 = "isDisconnected" ascii //weight: 1
        $x_1_3 = "RunAntiAnalysis" ascii //weight: 1
        $x_1_4 = "USBNM" ascii //weight: 1
        $x_1_5 = "Spread" ascii //weight: 1
        $x_1_6 = "ConnectServer" ascii //weight: 1
        $x_1_7 = "DDos" ascii //weight: 1
        $x_1_8 = "INDATE" ascii //weight: 1
        $x_1_9 = "BeginConnect" ascii //weight: 1
        $x_1_10 = "capGetDriverDescriptionA" ascii //weight: 1
        $x_1_11 = "capCreateCaptureWindowA" ascii //weight: 1
        $x_1_12 = "SetCurrentProcessIsCritical" ascii //weight: 1
        $x_1_13 = "CriticalProcesses_Disable" ascii //weight: 1
        $x_1_14 = "CheckRemoteDebuggerPresent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SXB_2147962913_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SXB!MTB"
        threat_id = "2147962913"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "Low"
    strings:
        $x_20_1 = {0a 0d 08 02 7b 0c 00 00 04 20 00 01 00 00 14 09 28 ?? 00 00 0a 02 7b 0d 00 00 04 6f ?? 00 00 0a 26 11 05 17 d6 13 05 11 05 11 06 8e b7 32 9c}  //weight: 20, accuracy: Low
        $x_10_2 = {16 33 09 02 14 7d ?? 00 00 04 de 36 02 03 28 ?? 00 00 0a 7d ?? 00 00 04 02 7b ?? 00 00 04 2d 0b}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXQB_2147963546_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXQB!MTB"
        threat_id = "2147963546"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {13 04 2b 23 08 11 04 02 11 04 91 07 11 04 07 28 ?? ?? 00 06 25 26 69 5d 91 61 9c 11 04 1f 1c 28 ?? 00 00 06 d6 13 04 11 04 09 31 d8}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AARB_2147963547_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AARB!MTB"
        threat_id = "2147963547"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 07 08 8f ?? 00 00 01 25 71 ?? 00 00 01 06 08 11 04 59 91 20 ae 00 00 00 61 d2 61 d2 81 ?? 00 00 01 1c 13 09 38 ?? ff ff ff d0 ?? ?? 00 06 26 08 11 05 32 cb}  //weight: 5, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GP_2147963657_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GP!MTB"
        threat_id = "2147963657"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_8_1 = {2e 64 6c 6c 00 44 6f 6d 61 69 6e 4c 6f 61 64 65 72 00 6d 73 63 6f 72 6c 69 62 00 53 79 73 74 65 6d 00 4f 62 6a 65 63 74 00 53 79 73 74 65 6d 2e 52 65 66 6c 65 63 74 69 6f 6e 00 41 73 73 65 6d 62 6c 79 00 4c 6f 61 64 41 73 73 65 6d 62 6c 79 00 2e 63 74 6f 72 00 61 00 53 79 73 74 65 6d 2e 52 75 6e 74 69 6d 65 2e 43 6f 6d 70 69 6c 65 72 53 65 72 76 69 63 65 73 00 43 6f 6d 70 69 6c 61 74 69 6f 6e 52 65 6c 61 78 61 74 69 6f 6e 73 41 74 74 72 69 62 75 74 65 00 52 75 6e 74 69 6d 65 43 6f 6d 70 61 74 69 62 69 6c 69 74 79 41 74 74 72 69 62 75 74 65}  //weight: 8, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AHRB_2147963721_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AHRB!MTB"
        threat_id = "2147963721"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {09 14 fe 01 13 04 11 04 2c 05 ?? 13 0c 2b cc ?? 2b f9 14 0a dd ?? ?? 00 00 09 08 6f ?? ?? 00 0a 00 09 08 6f ?? ?? 00 0a 00 00 09 6f ?? ?? 00 0a 13 05}  //weight: 4, accuracy: Low
        $x_2_2 = {11 07 11 08 6f ?? 00 00 0a 00 11 08 6f ?? 00 00 0a 0a dd}  //weight: 2, accuracy: Low
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_NME_2147963845_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.NME!MTB"
        threat_id = "2147963845"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0c 00 00 06 0a 28 ?? 00 00 06 0b 28 ?? 00 00 06 0c 28 ?? 00 00 06 0d 06 07 08 09 28 ?? 00 00 0a 13 04 11 04 28 ?? 00 00 0a 28 ?? 00 00 0a 13 05 28 ?? 00 00 0a 11 05 6f ?? 00 00 0a 13 06 11 06 6f ?? 00 00 0a 14 14 6f ?? 00 00 0a 26 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_NMD_2147963902_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.NMD!MTB"
        threat_id = "2147963902"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {02 06 02 06 91 03 61 0b 12 01 28 ?? 00 00 0a 28 ?? 00 00 0a 9c 06 17 58 0a 06 02 8e 69 32 e1}  //weight: 4, accuracy: Low
        $x_2_2 = {0b 07 28 07 00 00 0a 07 28 08 00 00 0a 0c 08 6f 09 00 00 0a 14 14 6f 0a 00 00 0a 26 16 0d 09 1f 63 33 28 7e 0b 00 00 0a 72 27 00 00 70 17 6f 0c 00 00 0a 13 04 11 04 72 83 00 00 70 28 0d 00 00 0a 6f 0e 00 00 0a 6f 0f 00 00 0a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZGH_2147963967_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZGH!MTB"
        threat_id = "2147963967"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {63 11 04 1e 11 05 59 1f 1f 5f 62 60 d2 13 04 07 08 11 04 09 20 ff 00 00 00 5d 61 d2 9c 08 17 58 0c 08 02 8e 69 32 c0 07 2a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SLWN_2147964105_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SLWN!MTB"
        threat_id = "2147964105"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {7e 37 00 00 04 72 32 01 00 70 28 a8 01 00 06 73 e8 01 00 06 25 28 a9 01 00 06 16 6a 28 aa 01 00 06 25 25 28 a9 01 00 06}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AURB_2147964340_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AURB!MTB"
        threat_id = "2147964340"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {16 13 09 2b 23 11 07 11 09 11 07 11 09 91 11 08 11 09 11 08 6f ?? 00 00 0a 5d 6f ?? 00 00 0a 61 d2 9c 11 09 17 58 13 09 11 09 11 07 8e 69 32 d5}  //weight: 5, accuracy: Low
        $x_5_2 = {09 11 06 02 11 06 91 11 04 11 06 11 05 59 91 61 d2 9c 11 06 17 58 13 06 11 06 11 05 1f 10 58 2f 07 11 06 02 8e 69 32 d8}  //weight: 5, accuracy: High
        $x_5_3 = {09 11 05 11 06 58 02 11 05 11 06 58 91 11 04 11 06 91 61 d2 9c 11 06 17 58 13 06 11 06 1f 10 2f 0a 11 05 11 06 58 02 8e 69 32 d5}  //weight: 5, accuracy: High
        $x_5_4 = {11 0f 11 11 11 0f 11 11 91 11 10 11 11 11 10 6f ?? 00 00 0a 5d 6f ?? 00 00 0a 61 d2 9c 11 11 17 58 13 11 11 11 11 0f 8e 69 32 d5}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_MSIL_XWorm_AYD_2147964621_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AYD!MTB"
        threat_id = "2147964621"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "Microsoft_Edge0.My" ascii //weight: 5
        $x_1_2 = "Microsoft Edge0.exe" wide //weight: 1
        $x_1_3 = "$0981d105-8037-4783-a429-236ef24e5ea5" ascii //weight: 1
        $x_1_4 = "FromBase64String" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AYD_2147964621_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AYD!MTB"
        threat_id = "2147964621"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_7_1 = {11 10 11 11 94 13 0b 16 13 0c 2b 14 11 08 11 0c 11 08 11 0c 91 11 0b 61 d2 9c 11 0c 17 58 13 0c 11 0c 11 08 8e 69 32 e4 11 11 17 58 13 11 11 11 11 10 8e 69 32 ca}  //weight: 7, accuracy: High
        $x_2_2 = {11 08 11 09 11 07 11 09 18 5a 18 6f 19 00 00 0a 1f 10 28 1a 00 00 0a 9c 11 09 17 58 13 09 11 09 11 08 8e 69 32 da}  //weight: 2, accuracy: High
        $x_1_3 = "Add-MpPreference -ExclusionPath 'C:\\Users','C:\\ProgramData'" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_VXP_2147964762_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.VXP!MTB"
        threat_id = "2147964762"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {2c 05 17 13 23 2b 8e 19 2b f9 7e ff 02 00 04 2b 16 7e e1 02 00 04 fe 06 c3 05 00 06 73 06 02 00 0a 25 80 ff 02 00 04 13 0a 00 11 09 6f ?? 02 00 0a 13 0b 2b 00 2b 00 17 13 25 11 25}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZHG_2147965103_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZHG!MTB"
        threat_id = "2147965103"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {06 08 02 08 91 03 08 07 5d 91 61 08 1d 5a 20 ff 00 00 00 5f 61 d2 9c 08 20 10 27 00 00 5d 2d 06 16 28 ?? 00 00 0a 08 17 58 0c 08 02 8e 69 32 d0}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAO_2147965104_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAO!MTB"
        threat_id = "2147965104"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {0c 00 73 86 01 00 0a 0d 00 09 08 17 73 87 01 00 0a 13 05 11 05 02 16 02 8e 69 ?? ?? ?? 00 0a 00 11 05 ?? ?? ?? 00 0a 00 de 0e 00 11 05 2c 08 11 05 ?? ?? 00 00 0a 00 dc 09 13 04 11 04 0a de 0c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ARR_2147965155_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ARR!MTB"
        threat_id = "2147965155"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_15_1 = {13 0d 11 0d 74 ?? ?? ?? ?? 16 14 1d 20}  //weight: 15, accuracy: Low
        $x_5_2 = {13 0b 13 11 11 11 14 14 16}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ARR_2147965155_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ARR!MTB"
        threat_id = "2147965155"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {1b 14 14 17 8d ?? ?? ?? ?? 13 11 11 11 74 ?? ?? ?? ?? 16 17 9c 11 11}  //weight: 9, accuracy: Low
        $x_11_2 = {13 0f 11 0f 74 ?? ?? ?? ?? 16 11 0c 74 ?? ?? ?? ?? a2 11 0f 74 ?? ?? ?? ?? 13 10 11 10}  //weight: 11, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ARR_2147965155_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ARR!MTB"
        threat_id = "2147965155"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_12_1 = {6a 5a 07 58 20 ?? ?? ?? ?? 6a 5d 0a 07 1f 0d 6a 5a}  //weight: 12, accuracy: Low
        $x_8_2 = "K9mXvP2qR7tYbN3wE5uH8jL4zA6cF1vX" ascii //weight: 8
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ARR_2147965155_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ARR!MTB"
        threat_id = "2147965155"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {25 26 0c 11 06 08 16 08}  //weight: 1, accuracy: High
        $x_5_2 = "fox\\fox\\obj\\Debug\\fox.pdb" ascii //weight: 5
        $x_10_3 = "$cb4d0575-3bdd-4d59-a1f5-46bbcdd5701d" ascii //weight: 10
        $x_4_4 = "fox.exe" ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAP_2147965196_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAP!MTB"
        threat_id = "2147965196"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {07 08 06 08 91 1f 30 59 20 00 01 00 00 58 20 00 01 00 00 5d d1 9d 08 17 58 0c 08 06 8e 69 32 e0}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAP_2147965196_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAP!MTB"
        threat_id = "2147965196"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {06 09 06 09 91 05 09 05 8e 69 5d 91 61 d2 9c 09 17 58 0d 09 06 8e 69 32 e7}  //weight: 2, accuracy: High
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAP_2147965196_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAP!MTB"
        threat_id = "2147965196"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {73 0a 00 00 0a 13 04 11 04 09 17 73 0b 00 00 0a 13 05 11 05 08 16 08 8e 69 ?? ?? 00 00 0a 11 05 ?? ?? 00 00 0a de 0c 11 05 2c 07 11 05 ?? ?? 00 00 0a dc}  //weight: 2, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SVPO_2147965590_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SVPO!MTB"
        threat_id = "2147965590"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {09 28 15 00 00 2b 28 16 00 00 2b 73 88 01 00 0a 0d 11 0d 17 d6 13 0d 11 0d 20 10 27 00 00 31 09}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SVPO_2147965590_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SVPO!MTB"
        threat_id = "2147965590"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {11 09 11 0a 11 07 11 0a 91 11 08 11 0a 11 08 8e 69 5d 91 61 d2 9c 11 0a 17 58 13 0a 11 0a 11 07 8e 69 32 dc 11 09 13 0b de 3e}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAQ_2147965703_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAQ!MTB"
        threat_id = "2147965703"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {11 04 11 0e 11 04 8e 69 5d 91 11 0d 61 d2 13 0f 11 0c 11 0e 11 0a 11 0e 91 11 0f 61 d2 9c 11 0a 11 0e 91 11 0e 20 ff 00 00 00 5f d2 61 d2 13 0d 11 0e 17 58 13 0e 11 0e 11 0a 8e 69 32 c2}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAQ_2147965703_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAQ!MTB"
        threat_id = "2147965703"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {08 11 10 11 10 1f 5a 61 1f 5a 61 d2 9c 09 11 10 11 10 66 66 d2 9c 11 04 11 10 11 10 1a 62 11 10 1a 63 60 d2 9c 11 10 17 58 13 10 11 10 20 00 01 00 00 fe 04 2d ca}  //weight: 2, accuracy: High
        $x_1_2 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAQ_2147965703_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAQ!MTB"
        threat_id = "2147965703"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {11 06 11 05 16 73 0f 00 00 0a 13 07 00 07 8e 69 8d 15 00 00 01 13 08 11 07 11 08 16 11 08 8e 69 ?? ?? 00 00 0a 13 09 12 08 11 09 ?? ?? 00 00 2b 00 11 08 ?? ?? 00 00 0a 13 0a 11 0a ?? ?? 00 00 0a 13 0b 11 0b 14 ?? ?? 00 00 0a 13 0c 11 0c 2c 2d 00}  //weight: 2, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ABTK_2147965970_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ABTK!MTB"
        threat_id = "2147965970"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 04 16 16 6f ?? 00 00 0a 13 06 11 04 17 16 6f ?? 00 00 0a 13 07 11 05 16 12 06 28 ?? 00 00 0a 9c 11 05 17 12 06 28 ?? 00 00 0a 9c 11 05 18 12 06 28 ?? 00 00 0a 9c 11 05 19 12 07}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ABTK_2147965970_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ABTK!MTB"
        threat_id = "2147965970"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {11 08 17 58 20 00 01 00 00 5d 13 08 11 09 09 11 08 94 58 20 00 01 00 00 5d 13 09 09 11 08 94 13 0b 09 11 08 09 11 09 94 9e 09 11 09 11 0b 9e 09 09 11 08 94 09 11 09 94 58 20 00 01 00 00 5d 94 13 0c 06 11 0a 06 8e 69 5d 91 07 11 0a 07 8e 69 5d 91 61 d2 13 0d 08 11 0a 02 11 0a 91 11 0c d2 61 11 0d 61 d2 9c 11 0a 17 58 13 0a}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ABX_2147966167_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ABX!MTB"
        threat_id = "2147966167"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {11 14 17 58 20 00 01 00 00 5d 13 14 11 15 11 0f 11 14 94 58 20 00 01 00 00 5d 13 15 11 0f 11 14 94 13 17 11 0f 11 14 11 0f 11 15 94 9e 11 0f 11 15 11 17 9e 11 0b 11 16 11 0b 11 16 91 11 0f 11 0f 11 14 94 11 0f 11 15 94 58 20 00 01 00 00 5d 94 d2 61 d2 9c 11 16 17 58 13 16 11 16 11 0b 8e 69 32 9d}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SLWW_2147966177_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SLWW!MTB"
        threat_id = "2147966177"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {10 00 28 9c 00 00 0a 0a 03 20 4b 01 00 00 59 10 01 06 72 7f 00 00 70 6f 9d 00 00 0a 0b 02 03 61 0c 08 1f 11 5a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AFTB_2147966295_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AFTB!MTB"
        threat_id = "2147966295"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 13 04 08 11 04 6f ?? ?? 00 0a 00 11 04 6f ?? ?? 00 0a 13 05 00 28 ?? ?? 00 0a 13 06 11 06 07 6f ?? ?? 00 0a 00 11 06 07 6f ?? ?? 00 0a 00 11 06 17 6f ?? ?? 00 0a 00 11 06 18 6f ?? ?? 00 0a 00 00 11 06 6f ?? ?? 00 0a 13 07 11 05 11 07 28 ?? ?? 00 06 28 ?? ?? 00 2b 0a de 36}  //weight: 5, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SLWY_2147966450_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SLWY!MTB"
        threat_id = "2147966450"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {06 18 28 01 00 00 06 0b 07 28 02 00 00 06 0c 28 ?? 00 00 0a 72 ?? 78 04 70 28 ?? 00 00 0a 0d 09 08 28 ?? 00 00 0a 00 09 1f 1e 28 03 00 00 06 00 28 ?? 00 00 0a 72 ?? 78 04 70 28 ?? 00 00 0a 13 04}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAR_2147966456_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAR!MTB"
        threat_id = "2147966456"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {73 12 00 00 0a 0c 08 06 ?? ?? 00 00 0a 17 73 14 00 00 0a 0d 09 02 16 02 8e 69 ?? ?? 00 00 0a de 0a 09 2c 06 09 ?? ?? 00 00 0a dc 08 ?? ?? 00 00 0a 13 04 de 14}  //weight: 2, accuracy: Low
        $x_1_2 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SA_2147966665_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SA!MTB"
        threat_id = "2147966665"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {fe 0c 28 00 20 12 00 00 00 62 fe 0c 25 00 58 fe 0c 27 00 61 fe 0c 25 00 59 fe 0e 25 00 fe 0c 25 00 76 6c 6d 58 13 08 11 0d 11 06 17 59 40 53 00 00 00 11 05 16 3e 4b 00 00 00 11 08 11 09 61 13 12 16 13 13 38 2e 00 00 00 11 13 16 3e 0c 00 00 00 11 0f 1e 62 13 0f 11 10 1e 58 13 10 11 07 11 0e 11 13 58 11 12 11 0f 5f 11 10 1f 1f 5f 64 d2 9c 11 13 17 58 13 13 11 13 11 05 3f c9 ff ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AUTB_2147966988_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AUTB!MTB"
        threat_id = "2147966988"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 8e 69 8d ?? 00 00 01 0a 16 0b 2b 11 06 07 02 07 94 20 ?? ?? 00 00 61 d1 9d 07 17 58 0b 07 02 8e 69 32 e9 06 73 ?? 00 00 0a 2a}  //weight: 5, accuracy: Low
        $x_2_2 = {07 11 04 08 06 11 04 9a 6f ?? 00 00 0a 9c 11 04 17 58 13 04 11 04 06 8e 69 32 e5 07 2a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZCE_2147967268_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZCE!MTB"
        threat_id = "2147967268"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 06 8e 69 6a 28 ?? 00 00 0a 11 07 12 07 28 ?? 00 00 06 26 72 95 00 00 70 13 08 11 08 28 ?? 00 00 06 13 09 11 09 72 a7 00 00 70 28 ?? 00 00 0a 72 01 01 00 70 28 ?? 00 00 0a 28 06 00 00 06 13 0a 11 0a 28 ?? 00 00 06 13 0b 02 8e 69 16 30 08}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_VDA_2147967557_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.VDA!MTB"
        threat_id = "2147967557"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {28 71 00 00 06 2a d0 72 00 00 06 26 2a}  //weight: 5, accuracy: High
        $x_1_2 = "RijndaelManaged" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_DAE_2147967596_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.DAE!MTB"
        threat_id = "2147967596"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {00 08 11 09 84 95 13 08 08 11 09 84 08 11 07 84 95 9e 08 11 07 84 11 08 9e 09 11 0b 02 11 0b 91 08 08 11 09 84 95 08 11 07 84 95 d7 6e 20 ff 00 00 00 6a 5f 84 95 61 86 9c 11 0b 17 d6 13 0b 2b 88 11 0d}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_PWE_2147967597_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.PWE!MTB"
        threat_id = "2147967597"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "-NoProfile -NonInteractive -WindowStyle Hidden -Command \"Add-MpPreference -ExclusionPath \"C:\\\"" wide //weight: 5
        $x_3_2 = "CrypterStub\\Stub\\Stub\\obj\\x86\\Release\\Stub.pdb" ascii //weight: 3
        $x_2_3 = "Is the payload actually a compiled .NET .dll / .exe?" wide //weight: 2
        $x_1_4 = "XorDecrypt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SLXB_2147967682_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SLXB!MTB"
        threat_id = "2147967682"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {1c 13 05 2b 8f 02 8c 01 00 00 1b 28 13 00 00 0a 0b 1c 13 05 38 7b ff ff ff 02 8c 01 00 00 1b 28 14 00 00 0a 0b 1c 13 05 38 67 ff ff ff 06 17 58 0a}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AAC_2147968041_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AAC!AMTB"
        threat_id = "2147968041"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "23"
        strings_accuracy = "High"
    strings:
        $x_15_1 = "C:\\Users\\k\\source\\repos\\fox\\fox\\obj\\Debug\\fox.pdb" ascii //weight: 15
        $x_2_2 = "fox.exe" ascii //weight: 2
        $x_2_3 = "fox&&" ascii //weight: 2
        $x_2_4 = "fox.My" ascii //weight: 2
        $x_2_5 = "CreateInstance" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RVA_2147968280_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RVA!MTB"
        threat_id = "2147968280"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {9e 00 00 00 03 7b ?? 00 00 04 04 7b ?? 00 00 04 02 6f ?? 00 00 0a 0a 03 7b ?? 00 00 04 03 7b ?? 00 00 04 6f ?? 00 00 0a 59 0b 03 7b ?? 00 00 04 13 04 11 04 2c 61 00 03 7b ?? 00 00 04 12 00 28 ?? 00 00 0a 6f ?? 00 00 0a 00 07 17 59 25 0b 16 fe 02 16 fe 01 13 05 11 05 2c 02 2b 45 03 7b ?? 00 00 04 12 00 28 ?? 00 00 0a 6f ?? 00 00 0a 00 07 17 59 25 0b 16 fe 02 16 fe 01 13 06 11 06 2c 02 2b 1f 03 7b ?? 00 00 04 12 00 28 ?? 00 00 0a 6f ?? 00 00 0a 00}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AHUB_2147968347_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AHUB!MTB"
        threat_id = "2147968347"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {09 17 da 11 0b da 13 0c 11 04 11 0c 02 11 0b 91 11 05 61 9c 1d 13 0f 38 ?? fe ff ff 11 06 11 04 11 0c 91 6e d6 13 06 11 0b 17 d6 13 0b}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZOD_2147968989_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZOD!MTB"
        threat_id = "2147968989"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {1b 2b f6 11 07 1f 0f 62 11 0a 74 ?? 00 00 1b 11 0c 25 17 58 13 0c 93 11 05 61 60 13 07 1b 13 0e 38 ?? fe ff ff 11 0b 75 ?? 00 00 1b 8e 69 13 08 17 13 09 1f 0a 13 0e}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_LVM_2147969240_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.LVM!MTB"
        threat_id = "2147969240"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {11 04 75 a7 00 00 01 11 05 11 0a 75 49 00 00 1b 11 0c 11 07 58 11 09 59 93 61 11 0b 74 49 00 00 1b 11 09 11 0c 58 1f 11 58 11 08 5d 93 61 d1 6f 2f 01 00 0a 26 18 13 0e 38 61 fe ff ff}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_V_2147969802_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.V!AMTB"
        threat_id = "2147969802"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "Defobal.kerlaixo.odt" ascii //weight: 2
        $x_2_2 = "set_AddExtension" ascii //weight: 2
        $x_2_3 = "get_DarkOrange" ascii //weight: 2
        $n_100_4 = "Uninst.exe" ascii //weight: -100
        $n_100_5 = "Uninstaller.exe" ascii //weight: -100
        $n_100_6 = "Uninstal.exe" ascii //weight: -100
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZHC_2147970005_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZHC!MTB"
        threat_id = "2147970005"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {11 05 17 58 20 00 01 00 00 5d 13 05 11 06 06 11 05 91 58 20 00 01 00 00 5d 13 06 06 11 05 91 13 08 06 11 05 06 11 06 91 9c 06 11 06 11 08 9c 07 11 07 02 11 07 91 06 06 11 05 91 06 11 06 91 58 20 00 01 00 00 5d 91 61 d2 9c 11 07 17 58 13 07 11 07 02 8e 69 32 a9 07 2a}  //weight: 10, accuracy: High
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZLC_2147970111_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZLC!MTB"
        threat_id = "2147970111"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0a 13 09 11 09 11 07 6f ?? 00 00 0a 11 09 11 08 6f ?? 00 00 0a 11 09 6f ?? 00 00 0a 13 0a 11 06 73 ?? 00 00 0a 13 0b 11 0b 11 0a 16 73 ?? 00 00 0a 13 0c 11 06 8e 69 8d ?? 00 00 01 13 0d 11 0c 11 0d 16 11 0d 8e 69 6f ?? 00 00 0a 13 0e 12 0d 11 0e 28 ?? 00 00 2b 11 0d 28 ?? 00 00 0a 6f ?? 00 00 0a 13 0f 11 0f 14 28 ?? 00 00 0a 2c 27}  //weight: 10, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AZC_2147970561_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AZC!MTB"
        threat_id = "2147970561"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {11 07 20 6d 4e c6 41 5a 20 39 30 00 00 58 13 07 11 06 11 08 8f 06 00 00 01 25 71 06 00 00 01 11 07 1f 10 63 d2 61 d2 81 06 00 00 01 11 08 17 58 13 08 11 08 11 06 8e 69 32 c6}  //weight: 5, accuracy: High
        $x_1_2 = "FromBase64String" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_5_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_XWorm_ZTC_2147970640_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZTC!MTB"
        threat_id = "2147970640"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {25 16 03 6f ?? 01 00 0a 0a 12 00 28 ?? 01 00 0a 9c 25 17 03 6f ?? 01 00 0a 0a 12 00 28 ?? 01 00 0a 9c 25 18 03 6f ?? 01 00 0a 0a 12 00}  //weight: 6, accuracy: Low
        $x_4_2 = {25 2d 17 26 7e ?? 00 00 04 fe ?? a8 00 00 06 73 ?? 00 00 0a 25 80 ?? 00 00 04 28 ?? 00 00 2b 06 fe ?? ad 00 00 06 73 ?? 00 00 0a 28 ?? 00 00 2b 7e ?? 00 00 04 25 2d 17}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZBB_2147970942_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZBB!MTB"
        threat_id = "2147970942"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {06 11 06 91 13 09 06 11 06 06 11 07 91 9c 06 11 07 11 09 9c 11 05 11 08 02 11 08 91 06 06 11 06 91 06 11 07 91 58 20 ff 00 00 00 5f 91 61 d2 9c 11 08 17 58 13 08 11 08 02 8e 69 32 a8 11 05 2a}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ADWB_2147971133_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ADWB!MTB"
        threat_id = "2147971133"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 04 91 13 05 11 05 19 63 11 05 1b 62 60 d2 13 05 09 11 04 11 05 7e ?? 00 00 04 11 04 7e ?? 00 00 04 8e 69 5d 91 61 7e ?? 00 00 04 11 04 7e ?? 00 00 04 8e 69 5d 91 61 d2 9c 11 04 17 58 13 04 11 04 7e ?? 00 00 04 8e 69 32 b0}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GKK_2147971164_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GKK!MTB"
        threat_id = "2147971164"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {13 12 19 13 13 16 13 14 06 7b ?? 00 00 04 20 ?? ?? ?? ?? 5a 06 7b ?? 00 00 04 20 ?? ?? ?? ?? 5a 61 13 15 1a 13 16 06 7b ?? 00 00 04 18 5b 13 17 06 7b ?? 00 00 04 18 5b 13 18 06 7b ?? 00 00 04 06 7b ?? 00 00 04 5a 06 7b ?? 00 00 04 06 7b ?? 00 00 04 5a 58 6c 28 ?? 00 00 0a 13 19 00 06 6f ?? 01 00 06 28 ?? 00 00 2b 13 1b 2b 00 11 1b 2a}  //weight: 10, accuracy: Low
        $x_1_2 = "KometenDatenBank.xml" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AMSN_2147971462_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AMSN!MTB"
        threat_id = "2147971462"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {11 06 94 58 20 00 01 00 00 5d 94 61 d2 9c 00 11 07 17 58 13 07 11 07 02 8e 69 fe 04 13 09 11 09 2d a2}  //weight: 4, accuracy: High
        $x_2_2 = "CreateDecryptor" ascii //weight: 2
        $x_2_3 = "FromBase64String" ascii //weight: 2
        $x_2_4 = "AmsiScanBuffer" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AOWB_2147971631_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AOWB!MTB"
        threat_id = "2147971631"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {11 05 17 58 20 00 01 00 00 5d 13 05 11 06 06 11 05 94 58 20 00 01 00 00 5d 13 06 06 11 05 94 13 09 06 11 05 06 11 06 94 9e 06 11 06 11 09 9e 11 07 11 08 02 11 08 91 06 06 11 05 94 06 11 06 94 58 20 00 01 00 00 5d 94 61 d2 9c 11 08 17 58 13 08 11 08 02 8e 69 32 a8}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AQWB_2147971635_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AQWB!MTB"
        threat_id = "2147971635"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {04 5b 0a 04 02 7b ?? 00 00 04 5d 0b 02 7b ?? 00 00 04 06 07 6f ?? ?? 00 0a 0c 19 8d ?? 00 00 01 25 16 12 02 28 ?? 00 00 0a 9c 25 17 12 02 28 ?? 00 00 0a 9c 25 18 12 02 28 ?? 00 00 0a 9c 0d 03 6f ?? ?? 00 0a 13 04 00 09 13 07}  //weight: 5, accuracy: Low
        $x_2_2 = {11 07 11 08 91 13 09 00 11 04 02 7b ?? 00 00 04 fe 04 16 fe 01 13 0a 11 0a 2c 02 2b 23 03 6f ?? 00 00 0a 11 09 6f ?? ?? 00 0a 00 11 04 17 58 13 04}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_STS_2147971973_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.STS!MTB"
        threat_id = "2147971973"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {11 06 2c 07 11 06 6f ?? 00 00 0a dc de 0c 11 05 2c 07 11 05 6f ?? 00 00 0a dc 06 07 7e ?? 00 00 04 28 ?? 00 00 06 6f ?? 00 00 0a 6f ?? 00 00 0a 06 18 6f ?? 00 00 0a 06 6f ?? 00 00 0a 09 16 09 8e 69 6f ?? 00 00 0a 13 04 06 6f ?? 00 00 0a 11 04 16 11 04 8e 69 6f ?? 00 00 0a 0c de 05 26 14 0c de 00}  //weight: 2, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
        $x_1_3 = "GetBytes" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AFSK_2147972075_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AFSK!MTB"
        threat_id = "2147972075"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_9_1 = {11 09 18 06 fe ?? ?? 00 00 06 73 ?? 00 00 0a 6f ?? 00 00 0a 00 11 09 19 06 fe ?? ?? 00 00 06 73 ?? 00 00 0a 6f ?? 00 00 0a 00 11 09 1a 06}  //weight: 9, accuracy: Low
        $x_1_2 = "GetPixel" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SLXD_2147972171_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SLXD!MTB"
        threat_id = "2147972171"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {28 05 00 00 0a 72 01 00 00 70 6f 06 00 00 0a 0b 00 07 14 fe 01 16 fe 01 13 11 11 11 2d 05 dd 61 02 00 00 07 6f 07 00 00 0a d4 8d 09 00 00 01 0a 07}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RVB_2147972184_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RVB!MTB"
        threat_id = "2147972184"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {57 9d a2 29 09 0f 00 00 00 fa 01 33 00 16 00 00 01 00 00 00 8f 00 00 00 15 00 00 00 c7 00 00 00 a0 00 00 00 9e 00 00 00 4f 01 00 00 05 00 00 00 4f 00 00 00 02 00 00 00 31 00 00 00 08 00 00 00 1c 00 00 00 26 00 00 00 2a 00 00 00 02 00 00 00 01 00 00 00 07 00 00 00 01 00 00 00 04 00 00 00 0e 00 00 00 10}  //weight: 2, accuracy: High
        $x_1_2 = "get_Jer" ascii //weight: 1
        $x_1_3 = "GetPixel" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AMXZ_2147972429_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AMXZ!MTB"
        threat_id = "2147972429"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {5b 03 02 7b ?? ?? 00 04 5d 6f ?? ?? 00 0a 0a 19 8d ?? ?? 00 01 25 16 12 00 28 ?? ?? 00 0a 9c 25 17 12 00 28 ?? ?? 00 0a 9c 25 18 12 00 28 ?? ?? 00 0a 9c 0b 2b 00 07 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAV_2147972794_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAV!MTB"
        threat_id = "2147972794"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {28 88 00 00 0a 1c 28 55 00 00 06 02 28 1f 00 00 0a 28 89 00 00 0a 0a 06 28 23 00 00 0a 03 28 c9 00 00 0a 20 f4 01 00 00 28 22 00 00 0a 02 ?? ?? 00 00 0a 72 37 07 00 70 ?? ?? 00 00 0a 2c 3b 72 41 07 00 70 73 cb 00 00 0a 0c 08 17 ?? ?? 00 00 0a 08 72 5f 07 00 70 06 28 61 00 00 0a 72 9f 07 00 70 28 61 00 00 0a 28 23 00 00 0a ?? ?? 00 00 0a 08 28 ce 00 00 0a 0b 2b 4d}  //weight: 2, accuracy: Low
        $x_1_2 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ASXB_2147973592_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ASXB!MTB"
        threat_id = "2147973592"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {57 9d a2 29 09 0f 00 00 00 00 00 00 00 00 00 00 02 00 00 00 66 00 00 00 1d 00 00 00 ?? 00 00 00 5e 00 00 00 35 00 00 00 9a 00 00 00 01 00 00 00 21 00 00 00 0b 00 00 00 10 00 00 00 02 00 00 00 06}  //weight: 2, accuracy: Low
        $x_2_2 = "WaterCycle.Properties.Resources" wide //weight: 2
        $x_1_3 = "jermutyunKhochndak" wide //weight: 1
        $x_1_4 = "GetPixel" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ZUA_2147973667_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ZUA!MTB"
        threat_id = "2147973667"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {5b 03 02 7b ?? 00 00 04 5d 6f ?? 00 00 0a 0a 19 02 7b ?? 00 00 04 02 7b ?? 00 00 04 59 28 ?? 00 00 0a 0b 02 02 7b ?? 00 00 04 07 58 7d ?? 00 00 04 07 8d ?? 00 00 01 0c 07 16 fe 02 13 05 11 05 2c 0a 08 16 12 00 28 ?? 00 00 0a 9c 07 17}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_YZH_2147973669_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.YZH!MTB"
        threat_id = "2147973669"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {5b 03 02 7b ?? 00 00 04 5d 6f ?? 00 00 0a 0a 04 19 5a 0b 19 8d ?? 00 00 1b 25 16 07 12 00 28 ?? 00 00 0a 73 ?? 00 00 0a a2 25 17 07 17 58 12}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_YZK_2147973671_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.YZK!MTB"
        threat_id = "2147973671"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {02 8e 69 8d ?? 00 00 01 0a 16 0b 16 0c 2b 1f 06 08 02 08 91 7e ?? 00 00 04 07 91 61 d2 9c 07 17 58 7e ?? 00 00 04 8e 69 5d 0b 08 17 58 0c 08 02 8e 69 32 db 06}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BAS_2147973696_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BAS!MTB"
        threat_id = "2147973696"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {13 0a 2b 64 11 0a ?? ?? 00 00 0a ?? ?? 00 00 0a 13 0b 11 0b 72 37 00 00 70 28 0e 00 00 0a 2c 1d 28 0f 00 00 0a 11 0a ?? ?? 00 00 0a 74 01 00 00 1b ?? ?? 00 00 0a 28 12 00 00 0a 13 05 11 0b 72 41 00 00 70 28 0e 00 00 0a 2c 1d 28 0f 00 00 0a 11 0a ?? ?? 00 00 0a 74 01 00 00 1b ?? ?? 00 00 0a 28 12 00 00 0a 13 06 11 0a ?? ?? 00 00 0a 2d 93}  //weight: 2, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "Invoke" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SX_2147973775_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SX!MTB"
        threat_id = "2147973775"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {8e 69 20 00 30 00 00 1a 28 02 00 00 06 13 ?? 16 13 ?? 06 11 ?? 11 ?? 11 ?? 8e 69 12 ?? 28 04 00 00 06 26 16 13 ?? 06 11 ?? 11 ?? 8e 69 1f 20 12 ?? 28 03 00 00 06 26}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ABVK_2147973813_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ABVK!MTB"
        threat_id = "2147973813"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {d0 47 00 00 01 28 ?? 00 00 0a 72 8c 03 00 70 18 8d 3d 00 00 01 25 16 d0 03 00 00 01 28 ?? 00 00 0a a2 25 17 d0 03 00 00 01 28 ?? 00 00 0a a2 28 7d 00 00 0a 80 24 00 00 04 38 00 00 00 00 d0 2a 00 00 01 28 ?? 00 00 0a 72 9e 03 00 70}  //weight: 5, accuracy: Low
        $x_5_2 = {38 0c 00 00 00 11 02 39 d4 00 00 00 38 40 00 00 00 11 03 2a 03 16 3e bd 00 00 00 38 00 00 00 00 11 04 16 3e b0 00 00 00 38 5c 00 00 00 38 df ff ff ff 20 00 00 00 00 7e 89 00 00 04 7b 84 00 00 04 3a b1 ff ff ff 26 20 00 00 00 00 38 a6 ff ff ff 16 8d 43 00 00 01 13 03 38 42 00 00 00 11 00 02}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ABXG_2147974795_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ABXG!MTB"
        threat_id = "2147974795"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {13 04 00 07 6f ?? ?? 00 0a 13 05 11 04 07 6f ?? ?? 00 0a 7d 73 00 00 04 11 04 07 6f ?? ?? 00 0a 7d 75 00 00 04 11 04 07 6f ?? ?? 00 0a 7d 74 00 00 04 16 11 05 28 ?? ?? 00 0a 11 04 fe 06 7e 00 00 06 73 5f 01 00 0a 7e 70 00 00 04 25 2d 17 26}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_ABXG_2147974795_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.ABXG!MTB"
        threat_id = "2147974795"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {02 05 06 28 ?? 00 00 06 0d 0e 04 1f 61 6a 5d 6c 23 ?? ?? ?? ?? ?? ?? ?? ?? 5a 05 6c 58 06 6c 58 13 04 11 04 28 ?? 00 00 0a 13 06 11 06 2c 08}  //weight: 3, accuracy: Low
        $x_1_2 = {61 38 b4 fd ff ff 03 12 03 28 ?? 00 00 0a 6f ?? 00 00 0a 00}  //weight: 1, accuracy: Low
        $x_1_3 = "GetPixel" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_YYV_2147975183_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.YYV!MTB"
        threat_id = "2147975183"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {16 11 08 8e b7 17 da 13 29 13 1c 2b 17 11 08 11 1c 11 08 11 1c 91 20 aa 00 00 00 61 b4 9c 11 1c 17 d6 13 1c 11 1c 11 29 31 e3 16 11 07 8e b7 17 da 13 2a 13 1d 2b 17}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RVC_2147975294_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RVC!MTB"
        threat_id = "2147975294"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {57 97 a2 29 09 0f 00 00 00 00 00 00 00 00 00 00 02 00 00 00 a1 00 00 00 2e 00 00 00 ?? 01 00 00 c6 00 00 00 ?? 00 00 00 01 00 00 00 5c 01 00 00 38 00 00 00 0f 00 00 00 ?? 00 00 00 04 00 00 00 12 00 00 00 13 00 00 00 2e 00 00 00 1c 00 00 00 02 00 00 00 06 00 00 00 04 00 00 00 1e 00 00 00 0d 00 00 00 0b}  //weight: 2, accuracy: Low
        $x_2_2 = {57 d7 a2 fd 09 0f 00 00 00 fa 25 33 00 16 00 00 02 00 00 00 a3 00 00 00 38 00 00 00 ?? 01 00 00 a0 02 00 00 ?? 00 00 00 01 00 00 00 71 01 00 00 39 00 00 00 01 00 00 00 10 00 00 00 ?? 00 00 00 04 00 00 00 12 00 00 00 13 00 00 00 01 00 00 00 2f 00 00 00 01 00 00 00 1d 00 00 00 ?? 00 00 00 ?? 00 00 00 02 00 00 00 06 00 00 00 04 00 00 00 28 00 00 00 12 00 00 00 10}  //weight: 2, accuracy: Low
        $x_5_3 = "3e75babc-b16c-413d-8f02-1916c9ae8531" ascii //weight: 5
        $x_5_4 = "GetPixel" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_5_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_XWorm_AQYB_2147975775_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AQYB!MTB"
        threat_id = "2147975775"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {61 09 23 00 00 00 00 00 00 59 40 5a 6a 61 11 05 23 00 00 00 00 00 88 c3 40 5a 6a 61 11 09 6f ?? 00 00 0a 6a 61 13 0a 11 0a 21 ff ff ff ff ff 00 00 00 5f 13 0a 73 ?? 00 00 06 13 0b 73 ?? 00 00 06 13 0c 73 ?? 00 00 06 13 0d 73 ?? 00 00 06 13 0e 73 ?? 00 00 06 13 0f 11 0b 11 0c 6f ?? 00 00 06 11 0c 11 0d 6f ?? 00 00 06 11 0d 11 0e 6f ?? 00 00 06 11 0e 11 0f 6f ?? 00 00 06 73 ?? 00 00 06 25 02 7d ?? 00 00 04 25 03}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AXYB_2147976257_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AXYB!MTB"
        threat_id = "2147976257"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {20 7e 02 00 00 20 2e 02 00 00 28 ?? 00 00 2b 80 06 00 00 04 7e 08 00 00 04 28 ?? ?? 00 06 20 e1 02 00 00 20 b1 02 00 00 28 ?? 00 00 2b 80 08 00 00 04 1c 13 15 2b 94 7e 09 00 00 04 28 ?? ?? 00 06 20 c1 03 00 00 20 91 03 00 00 28 ?? 00 00 2b 80 09 00 00 04 7e 0a 00 00 04 28 ?? ?? 00 06 20 95 01 00 00 20 c5 01 00 00 28 ?? 00 00 2b 80 0a 00 00 04 17 13 15}  //weight: 5, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
        $x_1_3 = "FromBase64String" ascii //weight: 1
        $x_1_4 = "GetHostAddresses" ascii //weight: 1
        $x_1_5 = "set_UseShellExecute" ascii //weight: 1
        $x_1_6 = "get_MachineName" ascii //weight: 1
        $x_1_7 = "get_SystemDirectory" ascii //weight: 1
        $x_1_8 = "get_Is64BitOperatingSystem" ascii //weight: 1
        $x_1_9 = "GetDirectories" ascii //weight: 1
        $x_1_10 = "get_TotalPhysicalMemory" ascii //weight: 1
        $x_1_11 = "Mutex" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SES_2147976295_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SES!MTB"
        threat_id = "2147976295"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0c 07 08 7e ?? 00 00 04 28 ?? 00 00 06 6f ?? 00 00 0a 6f ?? 00 00 0a 07 18 6f ?? 00 00 0a 07 6f ?? 00 00 0a 02 0d 09 16 09 8e 69 6f ?? 00 00 0a 0a de}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RVD_2147976321_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RVD!MTB"
        threat_id = "2147976321"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {11 00 02 7b ?? 00 00 04 02 7b ?? 00 00 04 16 8f ?? 00 00 01 28 ?? ?? 00 0a 6f ?? ?? 00 0a 00 02 7b ?? 00 00 04 6f ?? ?? 00 0a 02 7b ?? 00 00 04 fe 04 16 fe 01 0a 06 2c 12 00 02 7b ?? 00 00 04 16 17 9c 73 ?? 00 00 06 0b 2b 14 73 ?? 00 00 06 25 02 7b ?? 00 00 04 7d ?? 00 00 04 0b 2b 00 07 2a 13}  //weight: 2, accuracy: Low
        $x_1_2 = "TermiteMound" ascii //weight: 1
        $x_1_3 = "get_Cringe" ascii //weight: 1
        $x_1_4 = "GetPixel" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GVN_2147976611_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GVN!MTB"
        threat_id = "2147976611"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {00 07 11 04 11 06 58 91 08 11 06 91 fe 01 13 0e 11 0e 2d 06 00 16 13 05 2b 12 00 11 06 17 58 13 06 11 06 1a fe 04 13 0e 11 0e 2d d4}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_GVN_2147976611_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.GVN!MTB"
        threat_id = "2147976611"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "<Xwormmm>" wide //weight: 10
        $x_10_2 = "powershell.exe -c explorer shell:::{3080F90E-D7AD-11D9-BD98-0000947B0257}" wide //weight: 10
        $x_10_3 = "HVNCDesktop" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RVE_2147977033_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RVE!MTB"
        threat_id = "2147977033"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {08 12 1a 28 ?? 00 00 0a 6f ?? ?? 00 0a 00 11 19 72 59 1f 00 70 23 00 00 00 00 00 00 f0 3f 6f ?? ?? 00 0a 00 08 6f ?? ?? 00 0a 07 fe 04 16 fe 01 13 4a 11 4a 2c 14 00 11 18 72 13 1f 00 70 17 6f ?? ?? 00 0a 00 38 f5 00 00 00 19 13 1e 38 ed 00 00 00 08 12 1a 28 ?? ?? 00 0a 6f ?? ?? 00 0a 00 11 19 72 59 1f 00 70 23 00 00 00 00 00 00 f0 3f 6f ?? ?? 00 0a 00 08 6f ?? ?? 00 0a 07 fe 04 16 fe 01 13 4b 11 4b 2c 14 00}  //weight: 2, accuracy: Low
        $x_1_2 = {57 15 a2 09 09 0b 00 00 00 fa 01 33 00 16 00 00 01 00 00 00 87 00 00 00 0a 00 00 00 67 00 00 00 36 00 00 00 3b 00 00 00 3c 01 00 00 16 00 00 00 1c 00 00 00 01 00 00 00 04 00 00 00 05 00 00 00 0b 00 00 00 01 00 00 00 09 00 00 00 01 00 00 00 02 00 00 00 01}  //weight: 1, accuracy: High
        $x_1_3 = "a3d942c5-bc5d-4fdf-bb8a-18f2e23e4522" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_A_2147977157_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.A!MTB"
        threat_id = "2147977157"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "<XWormmm>" wide //weight: 10
        $x_5_2 = "PhantomXWorm" wide //weight: 5
        $x_3_3 = "phantomsdk.dll" wide //weight: 3
        $x_2_4 = "Software\\PhantomPersistence" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_A_2147977157_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.A!MTB"
        threat_id = "2147977157"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {07 8e 69 6f ?? 00 00 0a 7e ?? 00 00 04 15 17 6f ?? 00 00 0a 26 7e ?? 00 00 04 06 6f ?? 00 00 0a 16}  //weight: 10, accuracy: Low
        $x_1_2 = "Chrome: CloneProfile Completed" wide //weight: 1
        $x_1_3 = "MicrosoftEdge: CloneProfile Completed" wide //weight: 1
        $x_1_4 = "HVNC" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AS_2147977185_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AS!MTB"
        threat_id = "2147977185"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {1f 32 0a 06 28 1e 03 00 06 28 37 00 00 0a 0b 07 74 56 00 00 1b 28 51 01 00 06 00 de 1d 25 28 30 00 00 0a 0c 00 08 6f 4f 02 00 0a}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AS_2147977185_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AS!MTB"
        threat_id = "2147977185"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 13 05 04 28 ?? 00 00 0a 13 04 02 28 ?? 00 00 0a 0d 73 ?? 00 00 0a 0b 07 20 80 00 00 00 6f ?? 00 00 0a 07 11 05 6f ?? 00 00 0a 07 11 04 6f ?? 00 00 0a 07 17 6f ?? 00 00 0a 07 18 6f ?? 00 00 0a 07 6f ?? 00 00 0a 0c 08 14 72 ?? ?? 00 70 19 8d ?? 00 00 01 13 07 11 07 16 09 a2 11 07 17 16 8c ?? 00 00 01 a2 11 07 18 09 8e b7 8c ?? 00 00 01 a2 11 07 13 08 11 08 14 14 19}  //weight: 5, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_XL_2147977701_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.XL!MTB"
        threat_id = "2147977701"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {8e 69 17 da 0b 03 0c 16 0d 2b 16 02 7b ?? 02 00 04 09 02 7b ?? 02 00 04 09 91 04 61 9c 09 08 d6 0d 08 1f 1f 63 09 61 08 1f 1f 63 07 61 31 dc 02 0a 2b 00 06 2a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AI_2147978055_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AI!MTB"
        threat_id = "2147978055"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {5a 59 0d 04 02 7b ?? ?? 00 04 08 09 6f ?? ?? 00 0a 7d ?? ?? 00 04 04 06 7d ?? ?? 00 04 07 2c 1c 07 17 2e 0c 04 7c ?? ?? 00 04 28 ?? ?? 00 0a 2a 04 7c ?? ?? 00 04 28 ?? ?? 00 0a 2a}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AI_2147978055_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AI!MTB"
        threat_id = "2147978055"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {13 05 2b 18 11 04 11 05 06 18 11 05 58 91 20 ?? 00 00 00 61 d2 9c 11 05 17 58 13 05 11 05 09 32 e3 28 18 00 00 0a 11 04}  //weight: 6, accuracy: Low
        $x_6_2 = {8e 69 28 1a 00 00 0a 72 0d 01 00 70 28 08 00 00 06 13 08 72 67 01 00 70 28 08 00 00 06 13 09 73 1b 00 00 0a 13 0b}  //weight: 6, accuracy: High
        $x_2_3 = "decrypted payload" wide //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RX_2147978148_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RX!MTB"
        threat_id = "2147978148"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {2c 2d 00 7e ?? 00 00 04 06 7e ?? 00 00 04 5b 06 06 7e ?? 00 00 04 5b 7e ?? 00 00 04 5a 59 6f ?? 00 00 0a 80 ?? 00 00 04 06 80 ?? 00 00 04 00 7e ?? 00 00 04 07 2c 1c 07 17 2e 0c 7f ?? 00 00 04 28 ?? 00 00 0a 2b 0a 7f ?? 00 00 04 28 ?? 00 00 0a 2b 0a 7f ?? 00 00 04 28 ?? 00 00 0a 6f ?? 00 00 0a 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AJ_2147978368_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AJ!MTB"
        threat_id = "2147978368"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {28 45 00 00 0a 02 28 46 00 00 0a 6f 47 00 00 0a 0a 16 0b 38 e3 00 00 00 06 07 6f 6e 00 00 0a 0d 12 03 28 62 00 00 0a 28 48 00 00 0a 0c 08 1e 2e 08 08 1f 0d 40 8f 00 00 00 28 34 00 00 06 20 00 01 00 00 72 3d 06 00 70 06 07 6f 6e 00 00 0a 0d 12 03 28 62 00 00 0a 28 48 00 00 0a 28 49 00 00 0a 28 12 00 00 0a 28 4a 00 00 0a 28 31 00 00 0a 17 1f 1e}  //weight: 6, accuracy: High
        $x_1_2 = "GZipStream" ascii //weight: 1
        $x_1_3 = "TransformFinalBlock" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RY_2147978464_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RY!MTB"
        threat_id = "2147978464"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {02 08 09 6f ?? 00 00 0a 13 08 07 12 08 28 ?? 00 00 0a 6f ?? 00 00 0a 00 07 6f ?? 00 00 0a 03 fe 04 16 fe 01 13 0c 11 0c 2c 06 73 ?? 00 00 06 7a 07 12 08 28 ?? 00 00 0a 6f ?? 00 00 0a 00 07 6f ?? 00 00 0a 03 fe 04 16 fe 01 13 0d 11 0d 2c 06 73 ?? 00 00 06 7a 07 12 08 28 ?? 00 00 0a 6f ?? 00 00 0a 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SD_2147978550_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SD!MTB"
        threat_id = "2147978550"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = {0b 14 0c 06 07 7e ?? ?? ?? 04 28 ?? ?? ?? 06 6f ?? ?? ?? 0a 6f ?? ?? ?? 0a 06 18 6f ?? ?? ?? 0a 06 6f ?? ?? ?? 0a 02 16 02 8e 69 6f ?? ?? ?? 0a 0c 08 0d de}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SD_2147978550_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SD!MTB"
        threat_id = "2147978550"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "PING!" ascii //weight: 1
        $x_1_2 = "pong" ascii //weight: 1
        $x_1_3 = "Xchat" ascii //weight: 1
        $x_1_4 = "UACFunc" ascii //weight: 1
        $x_1_5 = "Urlhide" ascii //weight: 1
        $x_1_6 = "StartDDos" ascii //weight: 1
        $x_1_7 = "RunShell" ascii //weight: 1
        $x_1_8 = "sendPlugin" ascii //weight: 1
        $x_1_9 = "PCRestart" ascii //weight: 1
        $x_1_10 = "OfflineKeylogger" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AVN_2147978598_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AVN!MTB"
        threat_id = "2147978598"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {11 0c 93 13 05 11 0a 75 0d 00 00 1b 11 0c 17 58 93 11 05 61 13 06 1f 0b 13 0e}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_YQ_2147978640_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.YQ!MTB"
        threat_id = "2147978640"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {25 16 07 1e 63 d2 1f 1f 61 d2 9c 25 17 07 1f 10 63 d2 1f 11 61 d2 9c 25 18 07 1f 38 63 d2 20 e4 00 00 00 61 d2 9c 25 19 07 16 63 d2 20 ed 00 00 00 61 d2 9c 25 1a 07 1f 18 63 d2 20 d2 00 00 00 61 d2 9c 25 1b 07}  //weight: 6, accuracy: High
        $x_4_2 = {11 04 11 05 11 06 28 ?? 00 00 0a 7e ?? 00 00 04 20 30 00 01 00 20 c5 39 00 00 28 ?? 00 00 0a 28 ?? 00 00 06 26}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AK_2147978710_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AK!MTB"
        threat_id = "2147978710"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {73 1c 00 00 0a 0a 02 28 ?? 00 00 06 28 ?? 00 00 06 0b 07 8e 69 28 ?? 00 00 0a 72 09 00 00 70 28 ?? 00 00 0a 28}  //weight: 6, accuracy: Low
        $x_1_2 = "GZipStream" ascii //weight: 1
        $x_1_3 = "TransformFinalBlock" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_RZ_2147978816_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.RZ!MTB"
        threat_id = "2147978816"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {57 1d b6 09 09 1f 00 00 00 fa 25 33 00 16 00 00 01 00 00 00 e8 00 00 00 68 00 00 00 ff 01 00 00 a8 03 00 00 58 02 00 00 05 03 00 00 64 00 00 00 01 05 00 00 aa 00 00 00 01 00 00 00 01 00 00 00 33 00 00 00 21 01 00 00 3a 02 00 00 7b 00 00 00 01 00 00 00 07 00 00 00 03 00 00 00 5a 00 00 00 05 00 00 00 35}  //weight: 2, accuracy: High
        $x_1_2 = "Lestenarosh.56738245.webp" ascii //weight: 1
        $x_1_3 = "StringBuilder" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_CC_2147978879_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.CC!MTB"
        threat_id = "2147978879"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 13 08 11 08 09 6f ?? 00 00 0a 11 08 11 04 6f ?? 00 00 0a 11 08 17 6f ?? 00 00 0a 11 08 18 6f ?? 00 00 0a 07 73 ?? 00 00 0a 13 09 11 09 11 08 6f ?? 00 00 0a 16 73 ?? 00 00 0a 13 0a 73 ?? 00 00 0a 13 0b 11 0a 11 0b 6f ?? 00 00 0a 11 0b 6f ?? 00 00 0a 13 07 de 0c}  //weight: 5, accuracy: Low
        $x_2_2 = {16 0b 2b 13 06 07 02 07 91 03 07 03 8e 69 5d 91 61 d2 9c 07 17 58 0b 07 02 8e 69 32 e7}  //weight: 2, accuracy: High
        $x_1_3 = "FromBase64String" ascii //weight: 1
        $x_1_4 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AL_2147979979_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AL!MTB"
        threat_id = "2147979979"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {7e 0a 00 00 04 a2 09 74 0c 00 00 1b 1f 0e 28 ?? 00 00 06 a2 17 13 05 38 ?? fd ff ff 09}  //weight: 6, accuracy: Low
        $x_1_2 = "set_UseShellExecute" ascii //weight: 1
        $x_1_3 = "DownloadFile" ascii //weight: 1
        $x_1_4 = "GZipStream" ascii //weight: 1
        $x_1_5 = "GetTempPath" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MZC_2147980128_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MZC!MTB"
        threat_id = "2147980128"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {07 11 05 11 08 58 11 07 11 08 91 08 11 08 91 61 d2 9c 11 08 17 58 13 08 11 08 1f 10 32 e2}  //weight: 1, accuracy: High
        $x_1_2 = "SystemHost" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AW_2147980279_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AW!MTB"
        threat_id = "2147980279"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {0b 1f 5a 0c 16 0d 2b 0f 07 09 02 09 17 58 91 08 61 d2 9c 09 17 58 0d 09 06 17 59 32 eb 07 73 ?? 00 00 0a 16 73 ?? 00 00 0a 13 04 73 ?? 00 00 0a 13 05 11 04 11 05 6f}  //weight: 1, accuracy: Low
        $x_2_2 = {0a 14 0b 06 6f ?? 00 00 0a 0c 16 0d 2b 1c 08 09 9a 13 04 11 04 72 ?? 00 00 70 6f ?? 00 00 0a 2c 05 11 04 0b 2b 0a 09 17 58 0d 09 08 8e 69}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AW_2147980279_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AW!MTB"
        threat_id = "2147980279"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {72 6b 0f 00 70 28 ?? 00 00 06 28 ?? 00 00 06 0c 08 8e 69 13 04 12 04 28 ?? 00 00 0a 72 67 0f 00 70 28 ?? 00 00 0a 13 05 12 05 28 ?? 00 00 0a 28 ?? 00 00 0a 28 ?? 00 00 06 0d 07 09 16 09 8e 69 6f ?? 00 00 0a 00 07 08 16 08 8e 69 6f ?? 00 00 0a 00 7e 15 00 00 04 15 17 6f ?? 00 00 0a 26 7e 15 00 00 04 07 6f ?? 00 00 0a 16 07 6f ?? 00 00 0a 69 16 6f ?? 00 00 0a 26 28}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_SJ_2147980312_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.SJ!MTB"
        threat_id = "2147980312"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {02 28 9e 00 00 0a 13 08 20 05 00 00 00 fe 0e 06 00 38 6d fe ff ff 11 04 11 07 6f 0e 01 00 0a 20 08 00 00 00 7e 36 50 00 04 7b 4e 50 00 04 3a 54 fe ff ff 26 20 01 00 00 00 38 49 fe ff ff 11 05 16 11 07 16 1f 10 28 0f 01 00 0a 20 0d 00 00 00 38 32 fe ff ff 11 05 16 11 07 1f 0f 1f 10 28 0f 01 00 0a 20}  //weight: 1, accuracy: High
        $x_1_2 = "MetroFramework.Properties.Resources" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_CW_2147980411_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.CW!MTB"
        threat_id = "2147980411"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 13 04 00 73 ?? 00 00 0a 13 05 09 6f ?? 00 00 0a 1e 5b 13 06 16 13 07 2b 7d 20 00 10 00 00 02 8e 69 11 07 da 28 ?? 00 00 0a 13 08 11 07 11 08 d6 02 8e 69 fe 04 16 fe 01 13 09 11 09 2c 20 11 04 02 11 07 11 08 6f ?? 00 00 0a 13 0a 11 05 11 0a 16 11 0a 8e 69 6f ?? 00 00 0a 00 00 2b 30 00 11 08 11 06 d6 17 da 17 d6 8d ?? 00 00 01 13 0b 11 04 02 11 07 11 08 11 0b 16 6f ?? 00 00 0a 13 0c 11 05 11 0b 16 11 0c 6f ?? 00 00 0a 00 00 11 07 11 08 d6 13 07 00 11 07 02 8e 69 fe 04 13 0d 11 0d 3a ?? ff ff ff 11 05 6f ?? 00 00 0a 0a de 28}  //weight: 5, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_WB_2147981203_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.WB!MTB"
        threat_id = "2147981203"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {06 11 05 91 13 06 11 05 1f 09 5d 16 fe 01 13 07 11 07 2c 09 11 06 1f 6e 61 b4 13 06 00 00 07 11 05 11 06 9c 11 05 17 d6 13 05 11 05 11 04 31 d0}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_DI_2147981251_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.DI!MTB"
        threat_id = "2147981251"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {08 09 06 09 91 07 09 07 8e 69 5d 91 61 09 1d 5a 1f 0d 58 d2 61 d2 9c 09 17 58 0d 09 06 8e 69 32 df}  //weight: 2, accuracy: High
        $x_3_2 = {0a 13 07 11 07 11 06 6f ?? 00 00 0a 16 73 ?? 00 00 0a 13 08 73 ?? 00 00 0a 13 09 11 08 11 09 6f ?? 00 00 0a 11 09 6f ?? 00 00 0a 13 0a 11 0a 73 ?? 00 00 0a 13 0b 11 0b 16 73 ?? 00 00 0a 13 0c 73 ?? 00 00 0a 13 0d 11 0c 11 0d 6f ?? 00 00 0a 11 0d 6f ?? 00 00 0a 13 0e de 54}  //weight: 3, accuracy: Low
        $x_3_3 = {16 13 08 2b 51 11 06 17 58 20 ff 00 00 00 5f 13 06 11 07 06 11 06 94 58 20 ff 00 00 00 5f 13 07 06 11 06 94 13 09 06 11 06 06 11 07 94 9e 06 11 07 11 09 9e 11 05 11 08 02 11 08 91 06 06 11 06 94 06 11 07 94 58 20 ff 00 00 00 5f 94 61 d2 9c 11 08 17 58 13 08 11 08 02 8e 69 32 a8}  //weight: 3, accuracy: High
        $x_3_4 = {0a 13 0d 11 0d 11 0a 6f ?? 00 00 0a 11 0d 11 0b 6f ?? 00 00 0a 11 0d 17 6f ?? 00 00 0a 11 0d 18 6f ?? 00 00 0a 73 ?? 00 00 0a 13 0e 11 0e 11 0d 6f ?? 00 00 0a 17 73 ?? 00 00 0a 13 0f 11 0f 11 09 16 11 09 8e 69 6f ?? 00 00 0a 11 0f 6f ?? 00 00 0a 11 0e 6f ?? 00 00 0a 13 0c de 0c}  //weight: 3, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_3_*) and 1 of ($x_2_*))) or
            ((2 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_XWorm_WG_2147981330_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.WG!MTB"
        threat_id = "2147981330"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {26 11 09 6f ?? 00 00 0a 28 ?? 00 00 0a 13 0a 16 13 0b 2b 17 11 0a 11 0b 11 0a 11 0b 91 20 a5 00 00 00 61 d2 9c 11 0b 17 58 13 0b 11 0b 11 0a 8e 69 fe 04 13 19 11 19 2d db}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_DL_2147981522_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.DL!MTB"
        threat_id = "2147981522"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {04 03 06 6f ?? ?? 00 0a 0d 02 7b ?? ?? 00 04 12 03 28 ?? ?? 00 0a 6f ?? ?? 00 0a 00 02 7b ?? ?? 00 04 6f ?? ?? 00 0a 02 7b ?? ?? 00 04 7b ?? ?? 00 04 fe 04 16 fe 01 13 05 11 05 2c 02 2b 6f 02 7b ?? ?? 00 04 12 03 28 ?? ?? 00 0a 6f ?? ?? 00 0a 00 02 7b ?? ?? 00 04 6f ?? ?? 00 0a 02 7b ?? ?? 00 04 7b ?? ?? 00 04 fe 04 16 fe 01 13 06 11 06 2c 02 2b 39 02 7b ?? ?? 00 04 12 03 28 ?? ?? 00 0a 6f ?? ?? 00 0a 00 06 17 58 0a 00 06 02 7b ?? ?? 00 04 fe 04 13 07 11 07}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_EL_2147981691_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.EL!MTB"
        threat_id = "2147981691"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "BeginSend" ascii //weight: 1
        $x_1_2 = "XClient.exe" ascii //weight: 1
        $x_1_3 = "get_Registry" ascii //weight: 1
        $x_1_4 = "DownloadFile" ascii //weight: 1
        $x_1_5 = "SocketShutdown" ascii //weight: 1
        $x_1_6 = "get_StartupPath" ascii //weight: 1
        $x_1_7 = "set_UseShellExecute" ascii //weight: 1
        $x_1_8 = "capCreateCaptureWindowA" ascii //weight: 1
        $x_1_9 = "capGetDriverDescriptionA" ascii //weight: 1
        $x_1_10 = "CheckRemoteDebuggerPresent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AN_2147981717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AN!MTB"
        threat_id = "2147981717"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {0c 08 74 1b 00 00 01 02 7b 28 00 00 04 02 7b 29 00 00 04 20 8e 03 00 00 20 cc 03 00 00 28 04 00 00 2b 1e 1f 61 28 28 00 00 2b 1f 09 13 06 2b 91 1b 8d 07 00 00 01 13 04 11 04}  //weight: 6, accuracy: High
        $x_1_2 = "GetTempPath" ascii //weight: 1
        $x_1_3 = "get_StartupPath" ascii //weight: 1
        $x_1_4 = "GZipStream" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AO_2147981727_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AO!MTB"
        threat_id = "2147981727"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {18 17 1c 73 6f 00 00 0a 0c 08 74 1c 00 00 01 02 7b 24 00 00 04 02 7b 25 00 00 04 20 66 01 00 00 20 17 01 00 00 28 04 00 00 2b 20 1a 01 00 00 20 7f 01 00 00 28 21 00 00 2b 19 13 06 2b 8b}  //weight: 6, accuracy: High
        $x_1_2 = "GetTempPath" ascii //weight: 1
        $x_1_3 = "get_StartupPath" ascii //weight: 1
        $x_1_4 = "GZipStream" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AP_2147981859_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AP!MTB"
        threat_id = "2147981859"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {9a 0a 1a 13 09 38 59 ff ff ff 06 75 07 00 00 01 28 ?? 01 00 06 39 27 01 00 00 1e 13 09 38 41 ff ff ff 06 75 07 00 00 01 20 56 02 00 00 20 7a 02 00 00 28 ?? 00 00 2b 0b 07 74 0f 00 00 1b 13 07 16 13 09 38 1b ff ff ff}  //weight: 6, accuracy: Low
        $x_1_2 = "GetTempPath" ascii //weight: 1
        $x_1_3 = "get_StartupPath" ascii //weight: 1
        $x_1_4 = "GZipStream" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AV_2147982198_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AV!MTB"
        threat_id = "2147982198"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {02 28 13 00 00 0a 0b 16 13 09 38 b7 fe ff ff 11 04 75 89 00 00 01 07 75 03 00 00 1b 16 07 74 03 00 00 1b 8e b7 6f e2 00 00 0a 28 23 01 00 06 0d 1b 13 09 38 8e fe ff ff}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AV_2147982198_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AV!MTB"
        threat_id = "2147982198"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {11 04 11 05 6f ?? ?? 00 0a 13 09 07 12 09 28 ?? ?? 00 0a 6f ?? ?? 00 0a 00 07 6f ?? ?? 00 0a 02 7b ?? 00 00 04 fe 04 16 fe 01 13 0c 11 0c 2c 02 2b 4a 07 12 09 28 ?? ?? 00 0a 6f ?? ?? 00 0a 00 07}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AZ_2147982423_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AZ!MTB"
        threat_id = "2147982423"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {18 1f 46 28 7c 00 00 2b 1a 13 09 38 e5 fe ff ff 06 74 af 00 00 01 1f 18 1f 1a 28 7d 00 00 2b 13 04 02 28 8f 00 00 0a 0b 1c 13 09 38 c5 fe ff ff}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_VDC_2147982629_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.VDC!MTB"
        threat_id = "2147982629"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {02 7b 03 00 00 04 28 01 00 00 2b 28 4c 00 00 0a 0a 06 6f 4d 00 00 0a 17 9a 0b 7e 01 00 00 04 72 1f 02 00 70 28 4e 00 00 0a 0c 19 8d 4f 00 00 01 25 16 08 17 9a a2 25 17 08 19 9a a2 25 18 72 31 02 00 70 a2 0d 07 09 13 05 11 05}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_BY_2147982721_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.BY!MTB"
        threat_id = "2147982721"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "XClient.exe" ascii //weight: 2
        $x_1_2 = "set_UserAgent" ascii //weight: 1
        $x_1_3 = "DownloadFile" ascii //weight: 1
        $x_1_4 = "SetWindowsHookEx" ascii //weight: 1
        $x_1_5 = "GetForegroundWindow" ascii //weight: 1
        $x_1_6 = "GetKeyState" ascii //weight: 1
        $x_1_7 = "MapVirtualKey" ascii //weight: 1
        $x_1_8 = "CopyFromScreen" ascii //weight: 1
        $x_1_9 = "get_StartupPath" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_KN_2147982896_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.KN!MTB"
        threat_id = "2147982896"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "PING!" ascii //weight: 1
        $x_1_2 = "pong" ascii //weight: 1
        $x_1_3 = "Xchat" ascii //weight: 1
        $x_1_4 = "injRun" ascii //weight: 1
        $x_1_5 = "UACFunc" ascii //weight: 1
        $x_1_6 = "Urlhide" ascii //weight: 1
        $x_1_7 = "PCShutdown" ascii //weight: 1
        $x_1_8 = "RunRecovery" ascii //weight: 1
        $x_1_9 = "StartDDos" ascii //weight: 1
        $x_1_10 = "StartReport" ascii //weight: 1
        $x_1_11 = "RemovePlugins" ascii //weight: 1
        $x_1_12 = "[XWorm V5.6]" ascii //weight: 1
        $x_1_13 = "sendMessage?chat_id=" ascii //weight: 1
        $x_1_14 = "Select * from AntivirusProduct" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_VL_2147982924_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.VL!MTB"
        threat_id = "2147982924"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {0d 02 02 8e b7 17 da 91 1f 70 61 0a 02 8e b7 17 d6 8d ?? 00 00 01 0c 16 02 8e b7 17 da 13 06 13 05 2b 35 08 11 05 02 11 05 91 06 61 09 11 04 91 61 b4 9c}  //weight: 10, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_D_2147982940_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.D!MTB"
        threat_id = "2147982940"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "<XWormmm>" ascii //weight: 1
        $x_1_2 = "ETH_Address" ascii //weight: 1
        $x_1_3 = "[ File Encrypt ]" ascii //weight: 1
        $x_1_4 = "[ Chrome ]" ascii //weight: 1
        $x_1_5 = "[ Keylogger ]" ascii //weight: 1
        $x_1_6 = "[ WebCam ]" ascii //weight: 1
        $x_1_7 = "[ UAC ]" ascii //weight: 1
        $x_1_8 = "[ Ransomware ]" ascii //weight: 1
        $x_1_9 = "[ Antivirus ]" ascii //weight: 1
        $x_1_10 = "Passwords Was Saved @ ClientsFolder" ascii //weight: 1
        $x_1_11 = "HKEY_CURRENT_USER\\Software\\xXWorm" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_EI_2147983117_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.EI!MTB"
        threat_id = "2147983117"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {03 19 5b 0a 03 06 19 5a 59 0b 06 04 7b ?? 00 00 04 fe 01 16 fe 01 0c 08 2c 32 00 06 04 7b ?? 00 00 04 5b 0d 06 09 04 7b ?? 00 00 04 5a 59 13 04 04 02 7b ?? 00 00 04 09 11 04 6f ?? ?? 00 0a 7d ?? 00 00 04 04 06 7d ?? 00 00 04 00 07 2c 1e 07 17 2e 0d 04 7c ?? 00 00 04 28 ?? ?? 00 0a 2b 0b 04 7c ?? 00 00 04 28 ?? ?? 00 0a 2b 0b 04 7c ?? 00 00 04 28 ?? ?? 00 0a 13 05 2b 00 11 05 2a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_EO_2147983818_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.EO!MTB"
        threat_id = "2147983818"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 13 09 11 09 06 6f ?? 00 00 0a 6f ?? 00 00 0a 00 11 09 06 6f ?? 00 00 0a 6f ?? 00 00 0a 00 00 11 09 11 09 6f ?? 00 00 0a 11 09 6f ?? 00 00 0a 6f ?? 00 00 0a 13 0a 02 07 6f ?? 00 00 0a 11 0a 28 ?? 00 00 06 28 ?? 00 00 2b 6f ?? 00 00 0a 00 de 0e}  //weight: 5, accuracy: Low
        $x_3_2 = {11 2a 11 2c 61 20 00 01 00 00 5d 13 2d 11 11 11 2a 11 2c 11 2d 11 2d 11 2d 28 ?? ?? 00 0a 6f ?? ?? 00 0a 00 11 2c 17 d6 13 2c 11 2c 11 2b 31 d0}  //weight: 3, accuracy: Low
        $x_1_3 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_UQ_2147984211_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.UQ!MTB"
        threat_id = "2147984211"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {06 09 16 09 8e 69 6f ?? 00 00 0a 25 13 04 16 30 d0 08 6f ?? 00 00 0a 13 06 11 06 8e 69 1f 40 31 16 11 06 16 91 1f 4d 33 0e 11 06 17 91 1f 5a 33 06 11 06 13 07 de 18 de 03 26 de 00}  //weight: 5, accuracy: Low
        $x_5_2 = {31 05 14 13 07 de 59 08 09 16 11 04 6f ?? 00 00 0a 06 09 16 09 8e}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AQ_2147984433_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AQ!MTB"
        threat_id = "2147984433"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {72 61 06 00 70 28 44 00 00 06 28 46 00 00 06 0c 08 8e 69 13 04 12 04 28 12 00 00 0a 72 5d 06 00 70 28 64 00 00 0a 13 05 12 05 28 65 00 00 0a 28 13 00 00 0a 28 44 00 00 06 0d 07 09 16 09 8e 69 6f 5f 00 00 0a 00 07 08 16 08 8e 69 6f 5f 00 00 0a 00}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AR_2147984713_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AR!MTB"
        threat_id = "2147984713"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {1f 33 0a 06 28 ?? 03 00 06 28 37 00 00 0a 0b 07 74 1b 00 00 1b 28 ?? 01 00 06 00 de 1d 25 28 ?? 00 00 0a 0c 00 08 6f ?? 00 00 0a 16}  //weight: 6, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_MDD_2147985049_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.MDD!MTB"
        threat_id = "2147985049"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {07 03 6a 58 17 6a 59 03 17 59 66 6a 5f 0c 08 07 03 6a 58 fe 04 16 fe 01}  //weight: 1, accuracy: High
        $x_1_2 = "EDecimalTextString.Properties" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_FF_2147985093_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.FF!MTB"
        threat_id = "2147985093"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 04 06 9a 28 ?? 00 00 0a 13 06 16 11 06 8e b7 17 da 13 0b 13 07 2b 1b 11 06 11 07 11 06 11 07 91 07 09 11 07 d6 07 8e b7 5d 91 61 9c 11 07 17 d6 13 07 11 07 11 0b 31 df 08 11 06 16 11 06 8e b7 6f ?? 00 00 0a 09 11 06 8e b7 d6 0d 06 17 d6 0a 06 11 0a 31 aa 08 6f ?? 00 00 0a 2a}  //weight: 5, accuracy: Low
        $x_1_2 = "FromBase64String" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AT_2147985233_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AT!MTB"
        threat_id = "2147985233"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {13 04 02 28 08 00 00 0a 0b 1c 13 09 38 c2 fe ff ff 11 04 75 3e 00 00 01 07 75 03 00 00 1b 16 07 75 03 00 00 1b 8e b7 6f e1 00 00 0a 28 23 01 00 06 0d 1d 13 09 38 99 fe ff ff}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_AU_2147985234_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AU!MTB"
        threat_id = "2147985234"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_6_1 = {1d 13 09 38 1c ff ff ff 06 75 9d 00 00 01 11 05 75 03 00 00 1b 20 ba 03 00 00 20 99 03 00 00 28 ?? 00 00 2b 06 75 9d 00 00 01 18 20 c3 02 00 00 20 a4 02 00 00 28 ?? 00 00 2b 1f 0b 13 09 38 e1 fe ff ff 06 74 9d 00 00 01 20 92 01 00 00 20 df 01 00 00 28 ?? 00 00 2b 13 04 02 28 ?? 00 00 0a 0b 1e}  //weight: 6, accuracy: Low
        $x_6_2 = {18 20 93 02 00 00 20 b0 02 00 00 28 4d 00 00 2b 1e 13 09 38 e3 fe ff ff 06 75 9d 00 00 01 20 fd 01 00 00 20 c5 01 00 00 28 4e 00 00 2b 13 04 02 28 35 00 00 0a 0b 1c 13 09 38 bd fe ff ff 11 04 75 28 00 00 01 07 75 07 00 00 1b 16 07 75 07 00 00 1b 8e b7}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (1 of ($x*))
}

rule Trojan_MSIL_XWorm_AY_2147985732_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.AY!MTB"
        threat_id = "2147985732"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {13 04 02 28 1c 01 00 0a 0b 1f 09 13 09 38 c8 fe ff ff 11 04 75 a0 00 00 01 07 74 04 00 00 1b 16 07 75 04 00 00 1b 8e b7 6f 2d 01 00 0a 28 83 01 00 06 0d 18}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_XWorm_FN_2147985809_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/XWorm.FN!MTB"
        threat_id = "2147985809"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "XWorm"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {07 1f 57 02 61 d2 6f ?? 00 00 0a 2b 30 07 20 c7 00 00 00 02 61 d2 6f ?? 00 00 0a 07 1d 02 61 d2 6f ?? 00 00 0a 2b 16 07 1f 0f 02 61 d2 6f ?? 00 00 0a 07 1f 66 02 61 d2 6f ?? 00 00 0a 08 17 58 0c 08 11 04 31 a2}  //weight: 4, accuracy: Low
        $x_1_2 = "IsLogging" ascii //weight: 1
        $x_1_3 = "FromBase64String" ascii //weight: 1
        $x_1_4 = "faststealth=" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

