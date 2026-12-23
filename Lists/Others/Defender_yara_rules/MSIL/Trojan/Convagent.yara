rule Trojan_MSIL_Convagent_ALR_2147832709_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.ALR!MTB"
        threat_id = "2147832709"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = {70 a2 25 17 28 ?? ?? ?? 0a a2 25 18 72 b3 03 00 70 a2 25 19 28 ?? ?? ?? 0a a2 25 1a 72 07 04 00 70 a2 25 1b 28 ?? ?? ?? 0a a2 25 1c 72 43 04 00 70 a2 25 1d 28 ?? ?? ?? 0a a2 25 1e}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_NCS_2147838209_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.NCS!MTB"
        threat_id = "2147838209"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {7e 03 00 00 04 14 fe 01 0a 06 2c 22 00 72 ?? ?? ?? 70 d0 ?? ?? ?? 02 28 ?? ?? ?? 0a 6f ?? ?? ?? 0a 73 ?? ?? ?? 0a 0b 07 80 ?? ?? ?? 04 00 7e ?? ?? ?? 04 0c 2b 00 08 2a}  //weight: 5, accuracy: Low
        $x_1_2 = "xvid.Form1" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_NHD_2147838498_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.NHD!MTB"
        threat_id = "2147838498"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {02 14 7d 01 00 00 04 02 28 ?? 00 00 0a 00 00 02 28 ?? 00 00 06 00 72 ?? 00 00 70 0a 06 73 ?? 00 00 0a 0b 07 6f ?? 00 00 0a 00 72 ?? 00 00 70 0c 08 07 73 ?? 00 00 0a 0d 09 6f ?? 00 00 0a 6f ?? 00 00 0a 13 04 02 7b ?? 00 00 04 11 04 6f ?? 00 00 0a 00 07 6f ?? 00 00 0a}  //weight: 5, accuracy: Low
        $x_1_2 = "Programm.Properties.Resources" ascii //weight: 1
        $x_1_3 = "SELECT name FROM test1" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_NCF_2147841371_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.NCF!MTB"
        threat_id = "2147841371"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {28 70 00 00 0a 28 ?? ?? 00 0a 2c 07 20 ?? ?? 00 00 10 03 04 06 6f ?? ?? 00 0a 06 6f ?? ?? 00 0a 28 ?? ?? 00 0a 06 6f ?? ?? 00 0a 07 05 6f ?? ?? 00 06}  //weight: 5, accuracy: Low
        $x_1_2 = "muclB" ascii //weight: 1
        $x_1_3 = "TocToe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_PSJT_2147844435_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.PSJT!MTB"
        threat_id = "2147844435"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {09 8d 07 00 00 01 13 04 16 13 05 2b 22 08 28 08 00 00 0a 2d 1a 08 28 04 00 00 06 0a 11 04 11 05 06 1f 10 28 09 00 00 0a 9c 11 05 17 58 13 05}  //weight: 2, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_PSRI_2147850747_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.PSRI!MTB"
        threat_id = "2147850747"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {02 28 04 00 00 0a 2a}  //weight: 2, accuracy: High
        $x_1_2 = "gwgalg0k" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_SPP_2147852766_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.SPP!MTB"
        threat_id = "2147852766"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {17 8d 01 00 00 01 13 07 11 07 16 02 a2 11 07 0d 07 14 09 6f ?? ?? ?? 0a 13 04 11 04 14 fe 01 13 06 11 06 38 05 00 00 00}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_PSVQ_2147888535_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.PSVQ!MTB"
        threat_id = "2147888535"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {02 7b 31 00 00 04 07 6f ?? 00 00 0a 1f ec 16 73 3d 00 00 06 6f ?? 00 00 06 2b 4f 02 7b 31 00 00 04 07 6f ?? 00 00 0a 1f 14 16}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_NC_2147891688_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.NC!MTB"
        threat_id = "2147891688"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {8d 86 00 00 01 25 16 17 9c 25 17 17 9c 25 13 07 17 28 ?? 00 00 0a 26 11 07 16 91 2d 02 2b 20 11 0f 11 06 16 9a 28 ?? 00 00 0a d0 ?? 00 00 01 28 ?? 00 00 0a 28 ?? 00 00 0a 74 ?? 00 00 01 51}  //weight: 5, accuracy: Low
        $x_1_2 = "FirmaElettronicaDDT.frmFIRMA.resources" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_ACV_2147895326_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.ACV!MTB"
        threat_id = "2147895326"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = {16 0a 16 0b 2b 13 00 07 0a 07 1b fe 01 0c 08 2c 03 00 2b 0e 00 07 17 58 0b 07 1f 0a fe 04 0d 09 2d e4}  //weight: 2, accuracy: High
        $x_1_2 = "visula studio\\bucle\\obj\\Debug\\bucle.pdb" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_PTCF_2147896999_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.PTCF!MTB"
        threat_id = "2147896999"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {02 7b 04 00 00 04 6f 36 00 00 0a 6f 28 00 00 0a 0a 02 72 f9 00 00 70 06 72 19 01 00 70 28 ?? 00 00 0a 28 ?? 00 00 06 00 2a}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_KAB_2147910962_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.KAB!MTB"
        threat_id = "2147910962"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {07 08 91 04 58 d2 0d 07 08 17 58 91 04 58 d2 13 04 07 08 11 04 9c 07 08 17 58 09 9c 08 18 58 0c}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_SPBF_2147912759_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.SPBF!MTB"
        threat_id = "2147912759"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {16 0c 2b 29 00 06 08 8f 0c 00 00 01 25 71 0c 00 00 01 72 4b 00 00 70 08 1f 6e 5d 6f ?? 00 00 0a d2 61 d2 81 0c 00 00 01 00 08 17 58 0c}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_KAC_2147914905_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.KAC!MTB"
        threat_id = "2147914905"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "YuxzOWxhT7e5RvSI0clvBMy3KPi" wide //weight: 3
        $x_3_2 = {56 00 6f 00 64 00 53 00 6d 00 6f 00 45 00 70 00 70 00 74 00 4e 00 31 00 7a 00 4f 00 63 00 69}  //weight: 3, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_MX_2147925519_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.MX!MTB"
        threat_id = "2147925519"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {72 1f 01 00 70 07 72 cc 01 00 70 28 05 00 00 0a 28 03 00 00 06 00 72 e8 01 00 70 07 72 95 02 00 70 28 05 00 00 0a 28 03 00 00 06 00}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_AMCU_2147928401_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.AMCU!MTB"
        threat_id = "2147928401"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_4_1 = {0a 0b 00 07 28 ?? ?? 00 06 26 00 de 0b 07 2c 07 07 6f ?? 00 00 0a 00 dc 28 ?? ?? 00 06 28 ?? ?? 00 06 26 00 de 0b}  //weight: 4, accuracy: Low
        $x_1_2 = "CreateDecryptor" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_AORA_2147939597_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.AORA!MTB"
        threat_id = "2147939597"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {11 0b 16 73 ?? 00 00 0a 13 09 20 03 00 00 00 38 ?? ff ff ff 11 0b 11 08 16 1a 6f ?? 00 00 0a 26 20 02 00 00 00 38 ?? ff ff ff 11 08 16 28 ?? 00 00 0a 13 02 20 00 00 00 00 7e ?? 01 00 04 7b ?? 01 00 04 39 ?? ff ff ff 26 20 00 00 00 00 38}  //weight: 5, accuracy: Low
        $x_2_2 = {11 09 11 0c 11 05 11 02 11 05 59 6f ?? 00 00 0a 13 06}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_NG_2147940552_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.NG!MTB"
        threat_id = "2147940552"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Beendet sich selbst ohne Benutzerbenachrichtigung" ascii //weight: 1
        $x_1_2 = "Windows Error Reporting deaktivieren" ascii //weight: 1
        $x_1_3 = "Windows Security Notifications deaktivieren" ascii //weight: 1
        $x_1_4 = "DisableWindowsUpdateAccess" ascii //weight: 1
        $x_1_5 = "DisableAntiSpyware" ascii //weight: 1
        $x_2_6 = "WindowStyle Hidden -ExecutionPolicy Bypass -File" ascii //weight: 2
        $x_1_7 = "DisableRealtimeMonitoring $true" ascii //weight: 1
        $x_1_8 = "DisableIOAVProtection $true" ascii //weight: 1
        $x_1_9 = "DisableScriptScanning $true" ascii //weight: 1
        $x_1_10 = "Stop-Service WinDefend -Force" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_AB_2147945022_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.AB!MTB"
        threat_id = "2147945022"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "1"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {08 20 a0 8e cd e8 58 0d 09 20 b2 4f 09 d2 59 16 16 61 61 16 62 2b b1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_ALIB_2147955685_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.ALIB!MTB"
        threat_id = "2147955685"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {0a 06 02 7d ?? 00 00 04 06 03 7d ?? 00 00 04 06 7b ?? 00 00 04 06 fe ?? ?? 00 00 06 73 ?? 00 00 0a 02 7b ?? 00 00 04 7b ?? 00 00 04 02 7b ?? 00 00 04 04 6f ?? 00 00 0a 6f ?? 00 00 0a 28 ?? 00 00 2b 2a}  //weight: 5, accuracy: Low
        $x_2_2 = {01 25 16 0f 01 28 ?? 00 00 0a 9c 25 17 0f 01 28 ?? 00 00 0a 9c 25 18 0f 01 28 ?? 00 00 0a 9c}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_LMB_2147959453_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.LMB!MTB"
        threat_id = "2147959453"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {28 5d 02 00 06 2d 06 16 28 03 01 00 0a 7e 9c 02 00 04 2c 2f 17 80 9a 03 00 04 7e a4 02 00 04 25 2d 17 26 7e a3 02 00 04 fe 06 d6 01 00 06 73 61 00 00 0a 25 80 a4 02 00 04 73 62 00 00 0a 28 65 00 00 0a}  //weight: 20, accuracy: High
        $x_10_2 = {73 f0 01 00 06 80 a0 02 00 04 7e a0 02 00 04 6f e4 01 00 06 2b 2a 7e a0 02 00 04 6f df 01 00 06 2d 0a 7e a0 02 00 04 6f e7 01 00 06 73 04 01 00 0a 20 88 13 00 00 6f 05 01 00 0a 28 6a 00 00 0a 7e a1 02 00 04 2d cf 2a}  //weight: 10, accuracy: High
        $x_5_3 = "OffLineKeyLogger" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_MK_2147961106_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.MK!MTB"
        threat_id = "2147961106"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {28 0b 00 00 0a 16 9a 0a 72 01 00 00 70 72 0d 00 00 70 06 72 0d 00 00 70 28 0c 00 00 0a 28 0d 00 00 0a 26 00 de 21 0b 00 72 11 00 00 70 07 6f 0e 00 00 0a 28 0f 00 00 0a 28 10 00 00 0a 00 28 11 00 00 0a 26 00 de}  //weight: 20, accuracy: High
        $x_15_2 = "obj\\Debug\\SilentRunner" ascii //weight: 15
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_MKA_2147962370_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.MKA!MTB"
        threat_id = "2147962370"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "50"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {28 01 00 00 06 0a 06 7e 07 00 00 0a 28 08 00 00 0a 2c 08 06 16 28 02 00 00 06 26 73 03 00 00 06 26 2a}  //weight: 20, accuracy: High
        $x_15_2 = "VXNlci1BZ2VudA==,Q2FjaGUtQ29udHJvbA==,UHJhZ21h,QWNjZXB0" ascii //weight: 15
        $x_10_3 = "TWljcm9zb2Z0LUNyeXB0b0FQSS8xMC4w,bm8tY2FjaGU=,bm8tY2FjaGU=,Ki8q" ascii //weight: 10
        $x_5_4 = "L21zZG93bmxvYWQvdXBkYXRlL3YzL3N0YXRpYy90cnVzdGVkci9lbi9hdXRocm9vdHN0bC5jYWI/aWQ9e0dVSUR9" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_ARS_2147963754_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.ARS!MTB"
        threat_id = "2147963754"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_13_1 = {2d 08 03 28 ?? ?? ?? ?? 2b 01 16 0a de 05}  //weight: 13, accuracy: Low
        $x_2_2 = "tempcache.exe" ascii //weight: 2
        $x_5_3 = "Syntex%20Spoofer.exe" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_MKB_2147964086_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.MKB!MTB"
        threat_id = "2147964086"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_12_1 = "$execDir = $documentsPath + \"\\.__config_" ascii //weight: 12
        $x_8_2 = "Set-ItemProperty -Path $execDir -Name attributes -Value ([System.IO.FileAttributes]::Hidden)" ascii //weight: 8
        $x_5_3 = "Add-MpPreference -ExclusionPath $execDir" ascii //weight: 5
        $x_3_4 = "Decrypt the data" ascii //weight: 3
        $x_2_5 = "Run the payload" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_ARA_2147966544_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.ARA!MTB"
        threat_id = "2147966544"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "://newyorktlimes.life/api/values/id" ascii //weight: 2
        $x_2_2 = "\\work.ua.pdb" ascii //weight: 2
        $x_2_3 = "$c96be0a4-c391-421e-917e-3fe484d4c2e4" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_MKC_2147966560_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.MKC!MTB"
        threat_id = "2147966560"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {07 6f 14 00 00 0a 28 15 00 00 0a 6f 16 00 00 0a 28 17 00 00 0a 28 02 00 00 06}  //weight: 20, accuracy: High
        $x_10_2 = "schtasks.exe /create /TN 'ProgramsUpdate\\UpdateSecurity'" ascii //weight: 10
        $x_5_3 = "/SC minute /mo 4 /tr C:\\Users\\Public\\Libraries\\libupdate.com /f;" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_MCU_2147966910_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.MCU!MTB"
        threat_id = "2147966910"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 40 00 40 00 40 00 40 00 40 00 40 00 40 00 40 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 21 00 40 00 40 00 40 00 40 00 40 00 40}  //weight: 1, accuracy: High
        $x_1_2 = "gs2BH1fj.Resources.resource" ascii //weight: 1
        $x_10_3 = "Invoke" wide //weight: 10
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Convagent_VD_2147967550_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.VD!MTB"
        threat_id = "2147967550"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {00 14 fe 06 02 00 00 06 73 07 00 00 0a 73 08 00 00 0a 0b 07 06 6f 09 00 00 0a 6f 0a}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_ARR_2147969342_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.ARR!MTB"
        threat_id = "2147969342"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "Low"
    strings:
        $x_18_1 = {70 00 6f 00 77 00 65 00 72 00 73 00 68 00 65 00 6c 00 6c 00 20 00 2d 00 43 00 6f 00 6d 00 6d 00 61 00 6e 00 64 00 20 00 22 00 69 00 72 00 6d 00 20 00 68 00 [0-4] 70 00 73 00 3a 00 2f 00 2f 00 70 00 61 00 73 00 74 00 65 00 66 00 79 00 2e 00 61 00 70 00 70 00 2f 00 [0-16] 2f 00 72 00 61 00 77 00 20 00 7c 00 20 00 69 00 65 00 78 00 22 00}  //weight: 18, accuracy: Low
        $x_18_2 = {70 6f 77 65 72 73 68 65 6c 6c 20 2d 43 6f 6d 6d 61 6e 64 20 22 69 72 6d 20 68 [0-4] 70 73 3a 2f 2f 70 61 73 74 65 66 79 2e 61 70 70 2f [0-16] 2f 72 61 77 20 7c 20 69 65 78 22}  //weight: 18, accuracy: Low
        $x_2_3 = {26 07 0c de 09 28 ?? 00 00 0a 14 0c de 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_18_*) and 1 of ($x_2_*))) or
            ((2 of ($x_18_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_Convagent_ARR_2147969342_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.ARR!MTB"
        threat_id = "2147969342"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "$secureToken = ConvertTo-SecureString $telegramBotToken -AsPlainText -Force" ascii //weight: 6
        $x_4_2 = "$wc.UploadString(\"$JAMSKIE_DB_URL/activityLog.json\", \"POST\", $payload)" ascii //weight: 4
        $x_7_3 = "Initialize-SecureCredentials -telegramBotToken $result.Token -telegramChatId $result.ChatId" ascii //weight: 7
        $x_3_4 = "$success = Send-TelegramPhoto -imageStream $global:capturedImageStream -camera $global:currentCamera" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_SX_2147970478_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.SX!MTB"
        threat_id = "2147970478"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "60"
        strings_accuracy = "High"
    strings:
        $x_30_1 = "($existingState.PSObject.Properties.Name -contains \"previous_codex_lb_api_key\")) { $existingState.previous_codex_lb_api_key } else { [Environment]::GetEnvironmentVariable(\"CODEX_LB_API_KEY\", \"User\") }" ascii //weight: 30
        $x_20_2 = "[Environment]::SetEnvironmentVariable(\"CODEX_LB_API_KEY\", $ApiKey, \"User\")" ascii //weight: 20
        $x_10_3 = "$env:CODEX_LB_API_KEY = $ApiKey" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_LR_2147972419_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.LR!MTB"
        threat_id = "2147972419"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "30"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {7e 39 00 00 0a 25 72 97 00 00 70 6f 3a 00 00 0a 26 25 72 97 00 00 70 17 6f 3b 00 00 0a 25 72 f7 00 00 70 28 2b 00 00 0a 6f 2c 00 00 0a 6f 2d 00 00 0a 6f 3c 00 00 0a 72 f9 00 00 70 72 f7 00 00 70 6f 3c 00 00 0a 6f 3d 00 00 0a 1f 24 28 3e 00 00 0a 72 19 01 00 70 28 3f 00 00 0a 0b 72 49 01 00 70 07 72 6d 01 00 70 28 2e 00 00 0a 0c 12 02 16 28 11 00 00 06 26 06 2a}  //weight: 20, accuracy: High
        $x_10_2 = {73 28 00 00 0a 25 73 29 00 00 0a 25 72 23 00 00 70 6f 2a 00 00 0a 25 72 2b 00 00 70 28 2b 00 00 0a 6f 2c 00 00 0a 6f 2d 00 00 0a 72 47 00 00 70 28 2e 00 00 0a 6f 2f 00 00 0a 25 17 6f 30 00 00 0a 25 72 59 00 00 70 6f 31 00 00 0a 25 17 6f 32 00 00 0a 6f 33 00 00 0a 6f 34 00 00 0a 26 16 28 35 00 00 0a 2b 14 28 12 00 00 06 26 16 28 35 00 00 0a 2b 06 72 65 00 00 70 0a de 15}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_PLA_2147976393_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.PLA!MTB"
        threat_id = "2147976393"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "BuUbLfRSHpIKSxPpNzhnhYStnNOk.dll" ascii //weight: 1
        $x_1_2 = "UdEYmKdpi7Unp8CMW9HTg7jc" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_AV_2147983710_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.AV!MTB"
        threat_id = "2147983710"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_5_1 = {12 05 7f a5 00 00 04 28 ?? 00 00 0a 7d 7e 00 00 04 12 05 11 05 7b 83 00 00 04 ?? ?? ?? ?? 16 6a 28 ?? 00 00 06 16 17 17 6a}  //weight: 5, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Convagent_NV_2147985156_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Convagent.NV!MTB"
        threat_id = "2147985156"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Convagent"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "14"
        strings_accuracy = "Low"
    strings:
        $x_14_1 = {6a 58 e0 4c e0 16 54 08 20 ?? 00 00 00 6a 58 e0 09 e0 4c 55 08 20 ?? 00 00 00 6a 58 e0 09 1e 6a 58 55 08 1f ?? 6a 58 e0 16 6a 55}  //weight: 14, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

