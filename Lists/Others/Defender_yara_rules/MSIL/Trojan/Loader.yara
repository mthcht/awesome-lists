rule Trojan_MSIL_Loader_ARR_2147961324_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Loader.ARR!MTB"
        threat_id = "2147961324"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Loader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {0b 06 18 5d 16 fe 01 0c 08 2c 07}  //weight: 10, accuracy: High
        $x_8_2 = "start.exe" ascii //weight: 8
        $x_2_3 = "frEZpjRb" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_MSIL_Loader_AMTB_2147963852_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Loader!AMTB"
        threat_id = "2147963852"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Loader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "nemesis.exe" ascii //weight: 1
        $x_1_2 = "G:\\nemesis\\nemesis\\obj\\Release\\nemesis.pdb" ascii //weight: 1
        $x_1_3 = "WiFis.txt" ascii //weight: 1
        $x_1_4 = "InstalledApps.txt" ascii //weight: 1
        $x_1_5 = "nemesis_debug.txt" ascii //weight: 1
        $n_100_6 = "Uninst.exe" ascii //weight: -100
        $n_100_7 = "Uninstaller.exe" ascii //weight: -100
        $n_100_8 = "Uninstal.exe" ascii //weight: -100
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (all of ($x*))
}

rule Trojan_MSIL_Loader_A_2147984434_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/Loader.A!AMTB"
        threat_id = "2147984434"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "Loader"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "18"
        strings_accuracy = "Low"
    strings:
        $x_3_1 = "\"server\":  \"https://debian2.tail527d15.ts.net\"" ascii //weight: 3
        $x_3_2 = "\"payloadSha\":  \"" ascii //weight: 3
        $x_3_3 = "\"rsaModulus\":  \"uood1TvjUkRT48bX1Oe7wJwDYj4xmRX/HV1ZzKIoTx9U0OJhKKslcsPyosagTIOioSx/tsRMk6eh3+" ascii //weight: 3
        $x_3_4 = "\"certThumb\":  \"EC6ED6F26B3D9708EFC89620CAA4552A295FD3D1\"" ascii //weight: 3
        $x_2_5 = {22 00 70 00 61 00 79 00 6c 00 6f 00 61 00 64 00 4e 00 61 00 6d 00 65 00 22 00 3a 00 20 00 20 00 22 00 [0-15] 2e 00 65 00 78 00 65 00 22 00}  //weight: 2, accuracy: Low
        $x_2_6 = {22 70 61 79 6c 6f 61 64 4e 61 6d 65 22 3a 20 20 22 [0-15] 2e 65 78 65 22}  //weight: 2, accuracy: Low
        $x_2_7 = "\"blockVm\":  true" ascii //weight: 2
        $x_1_8 = "Confuser.Core 1.6.0+447341964f" ascii //weight: 1
        $x_1_9 = "CheckRemoteDebuggerPresent" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_3_*) and 2 of ($x_2_*) and 2 of ($x_1_*))) or
            ((4 of ($x_3_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

