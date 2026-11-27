package org.tsicoop.dxnode.profile;

import org.tsicoop.dxnode.registry.RegistryNode.Role;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Every pack the node has loaded, keyed by profile version and role: the content of a profile directory
 * laid out as {@code <dir>/<profile_version>/<role>.json}. Any broken pack refuses the whole set.
 */
public final class ProfileSet {

    private final Map<String, Map<Role, ProfilePack>> packs = new LinkedHashMap<>();

    public static ProfileSet load(Path dir) throws ProfileException {
        ProfileSet set = new ProfileSet();
        try (Stream<Path> versions = Files.list(dir)) {
            for (Path vdir : versions.filter(Files::isDirectory).sorted().collect(Collectors.toList())) {
                String version = vdir.getFileName().toString();
                for (Role r : Role.values()) {
                    Path f = vdir.resolve(r.name() + ".json");
                    if (Files.exists(f)) set.add(ProfilePack.load(f, version, r));
                }
            }
        } catch (IOException e) {
            throw new ProfileException("Cannot read profile directory " + dir + ": " + e.getMessage());
        }
        return set;
    }

    public ProfileSet add(ProfilePack p) {
        packs.computeIfAbsent(p.profileVersion, v -> new EnumMap<>(Role.class)).put(p.role, p);
        return this;
    }

    public ProfilePack pack(String version, Role role) {
        Map<Role, ProfilePack> m = packs.get(version);
        return m == null ? null : m.get(role);
    }

    public Set<String> versions() { return Collections.unmodifiableSet(new TreeSet<>(packs.keySet())); }
}
