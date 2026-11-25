package br.edu.uri.loja.security;

import br.edu.uri.loja.repository.AccountRepository;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class AccountUserDetailsService implements UserDetailsService {

    private final AccountRepository accounts;

    public AccountUserDetailsService(AccountRepository accounts) {
        this.accounts = accounts;
    }

    @Override
    public UserDetails loadUserByUsername(String username) {
        return accounts.findByUsername(username)
                .map(a -> User.withUsername(a.getUsername())
                        .password(a.getPasswordHash())
                        .roles(a.getRole())
                        .build())
                .orElseThrow(() -> new UsernameNotFoundException(username));
    }
}
