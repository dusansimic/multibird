<p align="center"><img src="assets/banner.svg" alt="multibird: several NetBird profiles running side by side without subnet collisions" width="100%"></p>

# multibird

Run several [NetBird](https://netbird.io) profiles at the same time. multibird compares the subnets of a
profile with the subnets of the host before it starts the profile. If there is a collision, the profile
does not start and the host network does not change.

**Status: in development.** Linux with systemd is first. macOS and Windows come later.

multibird is an independent project. It is not made or approved by NetBird.
