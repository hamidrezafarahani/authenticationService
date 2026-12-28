package ir.hamidrezafarahani.authenticationservice.repository;

import org.springframework.data.jpa.repository.JpaRepository;

import ir.hamidrezafarahani.authenticationservice.entity.Role;
import ir.hamidrezafarahani.authenticationservice.enums.RoleName;

import java.util.Optional;

public interface RoleRepository extends JpaRepository<Role, Long> {

    Optional<Role> findByName(RoleName name);
}