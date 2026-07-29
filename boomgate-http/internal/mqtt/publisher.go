package mqtt

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	paho "github.com/eclipse/paho.mqtt.golang"
	"boomgate-http/internal/telemetry"
)

type Publisher struct {
	client paho.Client
	topics []string
}

func NewPublisher(broker, clientID, user, pass, topic string) *Publisher {
	opts := paho.NewClientOptions().
		AddBroker(broker).
		SetClientID(clientID).
		SetUsername(user).
		SetPassword(pass).
		SetAutoReconnect(true).
		SetConnectRetry(true).
		SetConnectRetryInterval(5 * time.Second).
		SetKeepAlive(30 * time.Second).
		SetOnConnectHandler(func(_ paho.Client) {
			slog.Info("mqtt connected", "broker", broker)
		}).
		SetConnectionLostHandler(func(_ paho.Client, err error) {
			slog.Warn("mqtt connection lost", "error", err)
		})

	client := paho.NewClient(opts)

	// Connect asynchronously -- ConnectRetry will keep trying in the background
	go func() {
		token := client.Connect()
		token.Wait()
		if token.Error() != nil {
			slog.Warn("mqtt initial connect failed, will retry", "broker", broker, "error", token.Error())
		}
	}()

	// topic may be a comma-separated list, so the trap can dual-publish to more
	// than one topic (used during the boomgate/hits -> boomgate/hits rename to
	// feed the old + new topics simultaneously with zero dropped events).
	var topics []string
	for _, t := range strings.Split(topic, ",") {
		if t = strings.TrimSpace(t); t != "" {
			topics = append(topics, t)
		}
	}
	return &Publisher{client: client, topics: topics}
}

func (p *Publisher) Publish(event *telemetry.HitEvent) error {
	if !p.client.IsConnected() {
		return fmt.Errorf("mqtt not connected")
	}

	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}

	for _, topic := range p.topics {
		token := p.client.Publish(topic, 1, false, data)
		if !token.WaitTimeout(5 * time.Second) {
			return fmt.Errorf("mqtt publish timeout (%s)", topic)
		}
		if err := token.Error(); err != nil {
			return fmt.Errorf("publish %s: %w", topic, err)
		}
	}
	return nil
}

func (p *Publisher) Close() {
	p.client.Disconnect(1000)
}
