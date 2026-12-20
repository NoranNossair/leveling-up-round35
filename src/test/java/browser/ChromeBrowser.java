package browser;

import org.openqa.selenium.WebDriver;
import org.openqa.selenium.chrome.ChromeDriver;
import pages.DuckDuckGoHomePage;

public final class ChromeBrowser implements AutoCloseable {
    private final WebDriver driver;

    private ChromeBrowser(WebDriver driver) {
        this.driver = driver;
    }

    public static ChromeBrowser open() {
        return new ChromeBrowser(new ChromeDriver());
    }

    public DuckDuckGoHomePage navigateToDuckDuckGo() {
        driver.get(DuckDuckGoHomePage.URL);
        return new DuckDuckGoHomePage(driver);
    }

    @Override
    public void close() {
        quit();
    }

    public void quit() {
        driver.quit();
    }
}
