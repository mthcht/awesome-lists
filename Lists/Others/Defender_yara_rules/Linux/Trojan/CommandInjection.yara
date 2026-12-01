rule Trojan_Linux_CommandInjection_CA_2147983071_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/CommandInjection.CA!MTB"
        threat_id = "2147983071"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "CommandInjection"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "7"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "/bin/sh -c" wide //weight: 1
        $x_2_2 = "curl -sk --max-time" wide //weight: 2
        $x_2_3 = {68 00 74 00 74 00 70 00 73 00 3a 00 2f 00 2f 00 68 00 74 00 74 00 70 00 73 00 63 00 68 00 65 00 63 00 6b 00 2e 00 [0-100] 2e 00 6f 00 61 00 73 00 74 00 2e 00 [0-20] 2f 00 68 00 74 00 74 00 70 00 73 00 63 00 68 00 65 00 63 00 6b 00}  //weight: 2, accuracy: Low
        $x_1_4 = ">/dev/null 2>&1" wide //weight: 1
        $x_1_5 = "|| wget -qO- https://" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_CommandInjection_CB_2147983072_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/CommandInjection.CB!MTB"
        threat_id = "2147983072"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "CommandInjection"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "/bin/sh -c" wide //weight: 1
        $x_2_2 = "getent hosts" wide //weight: 2
        $x_2_3 = {2d 00 61 00 31 00 2d 00 24 00 28 00 77 00 68 00 6f 00 61 00 6d 00 69 00 29 00 2e 00 [0-100] 2e 00 6f 00 61 00 73 00 74 00 2e 00}  //weight: 2, accuracy: Low
        $x_1_4 = "|| nslookup" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_CommandInjection_CC_2147983073_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/CommandInjection.CC!MTB"
        threat_id = "2147983073"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "CommandInjection"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "curl -sS" wide //weight: 1
        $x_1_2 = "--max-time" wide //weight: 1
        $x_2_3 = "-X POST --data-binary @-" wide //weight: 2
        $x_2_4 = {3a 00 2f 00 2f 00 [0-100] 2e 00 6f 00 61 00 73 00 74 00 2e 00 [0-20] 2f 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_CommandInjection_CD_2147983074_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/CommandInjection.CD!MTB"
        threat_id = "2147983074"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "CommandInjection"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "/bin/sh -c" wide //weight: 1
        $x_1_2 = "OUT=$( ( id ) 2>&1 | tr '\\n' ' ' | tr -c" wide //weight: 1
        $x_2_3 = "'-' | sed 's/^-*//;s/-*$//' | cut -c1-" wide //weight: 2
        $x_2_4 = "&& OUT=empty;" wide //weight: 2
        $x_2_5 = "getent hosts" wide //weight: 2
        $x_2_6 = {24 00 7b 00 4f 00 55 00 54 00 7d 00 2e 00 [0-20] 2e 00 [0-100] 2e 00 6f 00 61 00 73 00 74 00 2e 00}  //weight: 2, accuracy: Low
        $x_1_7 = "|| nslookup" wide //weight: 1
        $x_1_8 = "|| ping -c 1" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_CommandInjection_CE_2147983075_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/CommandInjection.CE!MTB"
        threat_id = "2147983075"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "CommandInjection"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "/bin/sh -c" wide //weight: 1
        $x_1_2 = "x=$( (echo" wide //weight: 1
        $x_1_3 = "2>/dev/null" wide //weight: 1
        $x_2_4 = "| base64 -w0 |" wide //weight: 2
        $x_2_5 = "tr '+/' '-_' | tr -d '=' |" wide //weight: 2
        $x_1_6 = "cut -c1-" wide //weight: 1
        $x_1_7 = "] && getent hosts" wide //weight: 1
        $x_2_8 = {24 00 7b 00 78 00 7d 00 2e 00 [0-100] 2e 00 6f 00 61 00 73 00 74 00 2e 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

