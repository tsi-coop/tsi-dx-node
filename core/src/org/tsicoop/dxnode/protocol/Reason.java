package org.tsicoop.dxnode.protocol;

/** Why the node's shared code refused something. The pack gives each reason its protocol code. */
public enum Reason {
    UNKNOWN_PEER, PEER_SUSPENDED, REGISTRY_EXPIRED, REGISTRY_UNAVAILABLE,
    BAD_SIGNATURE, EXPIRED, REPLAY, BAD_REQUEST, BAD_REPLY, NOT_PERMITTED
}
