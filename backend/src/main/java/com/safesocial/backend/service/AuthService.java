package com.safesocial.backend.service;

import com.safesocial.backend.api.dto.AuthResponse;
import com.safesocial.backend.api.dto.LoginRequest;
import com.safesocial.backend.api.dto.RegisterRequest;
import com.safesocial.backend.domain.User;
import com.safesocial.backend.domain.UserRole;
import com.safesocial.backend.exception.DuplicateResourceException;
import com.safesocial.backend.repository.UserRepository;
import com.safesocial.backend.security.JwtService;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final AuditLogService auditLogService;

    public AuthService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            AuthenticationManager authenticationManager,
            AuditLogService auditLogService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.authenticationManager = authenticationManager;
        this.auditLogService = auditLogService;
    }

    public AuthResponse register(RegisterRequest request, String ipAddress) {
        String normalizedEmail = request.email().trim().toLowerCase();
        if (userRepository.existsByEmail(normalizedEmail)) {
            auditLogService.record(null, "AUTH_REGISTER_CONFLICT", ipAddress, "email=" + normalizedEmail);
            throw new DuplicateResourceException("An account with this email already exists");
        }

        User user = new User(
                normalizedEmail,
                passwordEncoder.encode(request.password()),
                UserRole.USER
        );
        userRepository.save(user);
        auditLogService.record(user, "AUTH_REGISTER_SUCCESS", ipAddress, "role=USER");

        return buildAuthResponse(user);
    }

    public AuthResponse login(LoginRequest request, String ipAddress) {
        String normalizedEmail = request.email().trim().toLowerCase();
        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(normalizedEmail, request.password())
            );
        } catch (BadCredentialsException ex) {
            auditLogService.record(null, "AUTH_LOGIN_FAILURE", ipAddress, "email=" + normalizedEmail);
            throw ex;
        }

        User user = userRepository.findByEmail(normalizedEmail)
                .orElseThrow(() -> new BadCredentialsException("Invalid email or password"));
        auditLogService.record(user, "AUTH_LOGIN_SUCCESS", ipAddress, null);

        return buildAuthResponse(user);
    }

    private AuthResponse buildAuthResponse(User user) {
        String token = jwtService.generateToken(user);
        return new AuthResponse(
                token,
                "Bearer",
                jwtService.getExpirationMs(),
                user.getId(),
                user.getEmail(),
                user.getRole().name()
        );
    }
}
