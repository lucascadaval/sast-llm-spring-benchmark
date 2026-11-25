package br.edu.uri.loja.web;

import br.edu.uri.loja.repository.AccountRepository;
import br.edu.uri.loja.repository.PurchaseOrderRepository;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AdminDashboardController {

    private final AccountRepository accounts;
    private final PurchaseOrderRepository orders;

    public AdminDashboardController(AccountRepository accounts, PurchaseOrderRepository orders) {
        this.accounts = accounts;
        this.orders = orders;
    }

    @GetMapping("/admin/stats")
    public Map<String, Long> stats() {
        return Map.of("accounts", accounts.count(), "orders", orders.count());
    }
}
