package ra.identiyservice;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.cloud.client.discovery.EnableDiscoveryClient;

@SpringBootApplication
@EnableDiscoveryClient
public class IdentiyServiceApplication {
    public static void main(String[] args) {
        SpringApplication.run(IdentiyServiceApplication.class, args);
    }

}
