package org.tsicoop.dxnode.profile;

/** A profile that cannot be loaded. The profile is refused as a whole; a node never runs half a profile. */
public class ProfileException extends Exception {
    public ProfileException(String message) { super(message); }
}
