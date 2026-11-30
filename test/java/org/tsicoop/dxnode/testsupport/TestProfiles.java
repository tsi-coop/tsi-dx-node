package org.tsicoop.dxnode.testsupport;

import org.tsicoop.dxnode.profile.ProfileException;
import org.tsicoop.dxnode.profile.ProfilePack;
import org.tsicoop.dxnode.profile.ProfileSet;
import org.tsicoop.dxnode.registry.RegistryNode.Role;

/**
 * A test profile covering all five relationship rules. It is not the author's profile: the real one is supplied
 * separately, and tests that depend on it are marked NOT-COVERED-YET until it arrives.
 */
public final class TestProfiles {

    private TestProfiles() {}

    private static final String REQ = "{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"purpose_code\"],\"properties\":{\"purpose_code\":{\"type\":\"string\"}}}";
    // A reply is an envelope too (spec 5.2), so the response schema describes the whole envelope and constrains its body.
    private static final String RESP = "{\"type\":\"object\",\"additionalProperties\":false,"
            + "\"required\":[\"dpdp\",\"service\",\"message_id\",\"correlation_id\",\"sent_at\",\"artefacts\",\"body\"],"
            + "\"properties\":{\"dpdp\":{\"type\":\"string\"},\"service\":{\"type\":\"string\"},\"message_id\":{\"type\":\"string\"},"
            + "\"correlation_id\":{\"type\":\"string\"},\"sent_at\":{\"type\":\"string\"},\"artefacts\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}},"
            + "\"body\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"decision\"],\"properties\":{\"decision\":{\"type\":\"string\"}}}}}";

    private static String svc(String id, String callerRole, String rule, String lane, String extra) {
        String sync = lane.equals("sync") ? ",\"response_schema\":" + RESP + ",\"timeout_ms\":10000" : "";
        return "{\"id\":\"" + id + "\",\"caller_roles\":[\"" + callerRole + "\"],\"relationship\":\"" + rule + "\",\"lane\":\"" + lane
                + "\",\"request_schema\":" + REQ + sync + ",\"ordering\":\"NONE\",\"idempotency_key\":\"request_id\"" + extra + "}";
    }

    public static String cmPack(String version) {
        return "{\"profile_version\":\"" + version + "\",\"role\":\"CM\",\"services\":["
                + svc("relay.consent.decision", "CM", "any registered CM", "sync", "") + ","
                + svc("cm.consent.withdraw", "DF", "caller.intermediary_cm_id == owner.cm_id", "async", ",\"retry\":{\"attempts\":5,\"schedule_seconds\":[30,120,480,1920]}")
                + "]}";
    }

    public static String dfPack(String version) {
        return "{\"profile_version\":\"" + version + "\",\"role\":\"DF\",\"services\":["
                + svc("fid.erasure.directive", "CM", "owner.intermediary_cm_id == caller.cm_id", "async", "") + ","
                + svc("fid.processor.ack", "DP", "caller in owner.declared_processors", "async", "")
                + "]}";
    }

    public static String dpPack(String version) {
        return "{\"profile_version\":\"" + version + "\",\"role\":\"DP\",\"services\":["
                + svc("proc.erasure.directive", "DF", "owner in caller.declared_processors", "async", "")
                + "]}";
    }

    public static ProfileSet set(String... versions) {
        try {
            ProfileSet s = new ProfileSet();
            for (String v : versions) {
                s.add(ProfilePack.parse(cmPack(v), v, Role.CM)).add(ProfilePack.parse(dfPack(v), v, Role.DF)).add(ProfilePack.parse(dpPack(v), v, Role.DP));
            }
            return s;
        } catch (ProfileException e) { throw new IllegalStateException(e); }
    }
}
