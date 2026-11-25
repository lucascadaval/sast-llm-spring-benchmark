package br.edu.uri.loja.web;

import br.edu.uri.loja.model.PurchaseOrder;
import br.edu.uri.loja.repository.PurchaseOrderRepository;
import java.security.Principal;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrderController {

    private final PurchaseOrderRepository orders;

    public OrderController(PurchaseOrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/api/orders/{id}")
    public ResponseEntity<PurchaseOrder> find(@PathVariable Long id, Principal principal) {
        return orders.findByIdAndOwner(id, principal.getName())
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }
}
