package ir.hamidrezafarahani.authenticationservice.config;

import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import ir.hamidrezafarahani.authenticationservice.entity.Role;
import ir.hamidrezafarahani.authenticationservice.enums.RoleName;
import ir.hamidrezafarahani.authenticationservice.repository.RoleRepository;
import lombok.RequiredArgsConstructor;

@Configuration
@RequiredArgsConstructor
public class RoleDataInitializer {

    private final RoleRepository roleRepository;

    @Bean
    CommandLineRunner initializeRoles() {
        return args -> {

            for (var roleName : RoleName.values()) {

                if (roleRepository.findByName(roleName).isEmpty()) {

                    var role = new Role();
                    role.setName(roleName);

                    roleRepository.save(role);
                }
            }
        };
    }
}
