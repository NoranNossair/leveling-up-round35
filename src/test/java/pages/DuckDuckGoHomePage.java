package pages;

import java.net.URI;
import org.openqa.selenium.WebDriver;

public final class DuckDuckGoHomePage {
    public static final String URL = "https://duckduckgo.com/";

    private final WebDriver driver;

    public DuckDuckGoHomePage(WebDriver driver) {
        this.driver = driver;
        String host = URI.create(driver.getCurrentUrl()).getHost();
        if (host == null || !host.equalsIgnoreCase("duckduckgo.com")) {
            throw new IllegalStateException(
                    "This is not DuckDuckGo, current page is: " + driver.getCurrentUrl());
        }
    }

    public String title() {
        return driver.getTitle();
    }
}
