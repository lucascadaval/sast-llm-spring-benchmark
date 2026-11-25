package br.edu.uri.loja.web;

import br.edu.uri.loja.model.CartSnapshot;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.util.List;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class CartRestoreController {

    private static final ObjectInputFilter CART_FILTER = ObjectInputFilter.Config.createFilter(
            "br.edu.uri.loja.model.CartSnapshot;java.util.ArrayList;java.lang.Long;java.lang.Number;"
                    + "java.lang.String;maxdepth=5;maxarray=10000;!*");

    @PostMapping(value = "/api/cart/restore", consumes = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public List<Long> restore(@RequestBody byte[] snapshot) throws IOException, ClassNotFoundException {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(snapshot))) {
            in.setObjectInputFilter(CART_FILTER);
            CartSnapshot cart = (CartSnapshot) in.readObject();
            return cart.getProductIds();
        }
    }
}
