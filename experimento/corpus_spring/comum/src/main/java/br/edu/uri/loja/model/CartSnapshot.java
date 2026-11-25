package br.edu.uri.loja.model;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

public class CartSnapshot implements Serializable {

    private static final long serialVersionUID = 1L;

    private String owner;
    private ArrayList<Long> productIds = new ArrayList<>();

    public String getOwner() { return owner; }
    public void setOwner(String owner) { this.owner = owner; }
    public List<Long> getProductIds() { return productIds; }
    public void setProductIds(List<Long> productIds) { this.productIds = new ArrayList<>(productIds); }
}
